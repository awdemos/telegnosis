//! Serial transport for user-supplied radio/underwater-acoustic/satellite modems.
//!
//! Protocol: each frame is a 4-byte little-endian length prefix followed by
//! exactly `len` bytes (bounded to 64 KiB). The `SerialIo` trait lets any
//! serial-ish backend be plugged in — including the fake modem used in tests.
//! Real hardware support lives behind the optional `serial` feature.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use crate::{LinkStatus, Transport, TransportError, TransportInfo};

/// Maximum frame we accept/send over serial (64 KiB) — way above the wire
/// protocol's own limits; the protocol layer is the real gate.
pub const MAX_SERIAL_FRAME: usize = 65536;

/// Trait abstracting bytes-in / bytes-out. Real hardware or a fake modem.
pub trait SerialIo: Send {
    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()>;
    fn read_exact(&mut self, buf: &mut [u8]) -> std::io::Result<()>;
    /// Read up to `buf.len()` bytes currently available; returns Ok(0) when idle/timed out.
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
}

const INCOMPLETE_STALL_BUDGET: std::time::Duration = std::time::Duration::from_millis(1_500);
const DEFAULT_MAX_PARTIAL_AGE: std::time::Duration = std::time::Duration::from_secs(15);

struct PartialTracker {
    first_ms: std::time::Instant,
    last_progress: std::time::Instant,
}

pub struct SerialTransport<S: SerialIo> {
    io: S,
    name: String,
    mtu: usize,
    rx: VecDeque<u8>,
    partial_tracker: Option<PartialTracker>,
    max_partial_age: std::time::Duration,
}

impl<S: SerialIo> SerialTransport<S> {
    pub fn new(io: S, name: &str, mtu: usize) -> Self {
        Self {
            io,
            name: name.to_string(),
            mtu,
            rx: VecDeque::new(),
            partial_tracker: None,
            max_partial_age: DEFAULT_MAX_PARTIAL_AGE,
        }
    }

    /// Override hard maximum partial-frame age (default 15s). Frames still making byte
    /// progress before this cap are never torn by the stall budget.
    pub fn with_max_partial_age(mut self, max_age: std::time::Duration) -> Self {
        self.max_partial_age = max_age.max(std::time::Duration::from_millis(1_000));
        self
    }

    fn effective_max_len(&self) -> usize {
        if self.mtu == 0 {
            MAX_SERIAL_FRAME
        } else {
            self.mtu.min(MAX_SERIAL_FRAME)
        }
    }

    fn len_at(&self, pos: usize) -> Option<usize> {
        if pos + 4 > self.rx.len() {
            return None;
        }
        Some(u32::from_le_bytes([
            self.rx[pos],
            self.rx[pos + 1],
            self.rx[pos + 2],
            self.rx[pos + 3],
        ]) as usize)
    }

    fn is_valid_chain_to_end(&self, start: usize) -> bool {
        let mut pos = start;
        let mut steps = 0;
        loop {
            if pos == self.rx.len() {
                return true;
            }
            if steps >= 64 {
                return false;
            }
            let Some(len) = self.len_at(pos) else {
                return false;
            };
            if len == 0 || len > self.effective_max_len() || pos + 4 + len > self.rx.len() {
                return false;
            }
            pos += 4 + len;
            steps += 1;
        }
    }

    /// Find a plausible offset in the buffer that forms complete length-prefixed
    /// frames reaching the end of currently buffered bytes.
    fn resync_to_chain(&mut self) -> bool {
        let limit = self.rx.len().saturating_sub(3).min(256);
        for i in 1..limit {
            if let Some(len) = self.len_at(i) {
                if len <= self.effective_max_len() && self.is_valid_chain_to_end(i) {
                    self.rx.drain(..i);
                    return true;
                }
            }
        }
        false
    }
}

impl<S: SerialIo> Transport for SerialTransport<S> {
    fn info(&self) -> TransportInfo {
        TransportInfo {
            name: self.name.clone(),
            mtu: self.mtu,
            full_duplex: true,
            unidirectional: false,
            capabilities: vec!["serial".into(), "half-duplex".into()],
        }
    }

    fn status(&self) -> LinkStatus {
        LinkStatus::Up
    }

    async fn mtu(&self) -> usize {
        self.mtu
    }

    async fn send(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        if frame.len() > self.effective_max_len() {
            return Err(TransportError::Unavailable(format!(
                "serial frame {}B exceeds configured mtu budget {}",
                frame.len(),
                self.effective_max_len()
            )));
        }
        let mut buf = Vec::with_capacity(4 + frame.len());
        buf.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        buf.extend_from_slice(frame);
        self.io
            .write_all(&buf)
            .map_err(|e| TransportError::Io(e.to_string()))?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        let mut chunk = [0u8; 4096];
        loop {
            // Bound synchronous resync work between yields so continuous noise
            // cannot starve the executor or defeat tokio::time::timeout.
            let mut popped = 0usize;
            while self.rx.len() >= 4 && popped < 256 {
                let len =
                    u32::from_le_bytes([self.rx[0], self.rx[1], self.rx[2], self.rx[3]]) as usize;
                if len > self.effective_max_len() {
                    if popped == 0 && self.resync_to_chain() {
                        self.partial_tracker = None;
                        continue;
                    }
                    let _ = self.rx.pop_front();
                    popped += 1;
                    continue;
                }
                if len == 0 {
                    let _ = self.rx.pop_front();
                    popped += 1;
                    continue;
                }
                if self.rx.len() >= 4 + len {
                    let frame: Vec<u8> = self.rx.iter().skip(4).take(len).copied().collect();
                    self.rx.drain(..4 + len);
                    self.partial_tracker = None;
                    return Ok(Some(frame));
                }
                // Plausible but incomplete prefix: never scan interior offsets while
                // within budgets. Tear only when NO new bytes arrived for 1.5s (stall),
                // or episode exceeded hard max_partial_age (15s default). Consecutive
                // stalled headers in one episode share the same tracker, so their
                // drops do not multiply wait time.
                let now = std::time::Instant::now();
                let tr = self.partial_tracker.get_or_insert(PartialTracker {
                    first_ms: now,
                    last_progress: now,
                });
                let stalled =
                    now.saturating_duration_since(tr.last_progress) >= INCOMPLETE_STALL_BUDGET;
                let too_old = now.saturating_duration_since(tr.first_ms) >= self.max_partial_age;
                if stalled || too_old {
                    if self.resync_to_chain() {
                        self.partial_tracker = None;
                        continue;
                    }
                    self.rx.drain(..4);
                    popped += 1;
                    continue;
                }
                break;
            }
            if self.rx.len() < 4 {
                self.partial_tracker = None;
            }
            while self.rx.len() > MAX_SERIAL_FRAME + 4096 {
                let _ = self.rx.pop_front();
            }
            if popped > 0 {
                tokio::task::yield_now().await;
            }

            match self.io.read(&mut chunk) {
                Ok(0) => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Ok(n) if n <= chunk.len() => {
                    self.rx.extend(&chunk[..n]);
                    let now = std::time::Instant::now();
                    if let Some(tr) = self.partial_tracker.as_mut() {
                        tr.last_progress = now;
                    }
                    tokio::task::yield_now().await;
                }
                Ok(n) => {
                    return Err(TransportError::Io(format!(
                        "serial driver overreported read count {n} > buffer {}",
                        chunk.len()
                    )));
                }
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::NotFound
                            | std::io::ErrorKind::UnexpectedEof
                    ) =>
                {
                    return Err(TransportError::Closed);
                }
                Err(e) => return Err(TransportError::Io(e.to_string())),
            }
        }
    }
}

/// In-process fake serial modem for development and testing.
/// No hardware is claimed; this exercises framing and byte-stream logic.
pub struct FakeModem {
    direction: Direction,
    link: Arc<FakeLink>,
    read_pending: Arc<Mutex<VecDeque<u8>>>, // bytes buffered for THIS side to read
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Direction {
    A,
    B,
}

struct FakeLink {
    a_read: Arc<Mutex<VecDeque<u8>>>, // feeds side A's read
    b_read: Arc<Mutex<VecDeque<u8>>>, // feeds side B's read
}

impl FakeModem {
    pub fn name(&self) -> &str {
        match self.direction {
            Direction::A => "fake-modem-a",
            Direction::B => "fake-modem-b",
        }
    }
}

/// A pair of fake modems; each side's writes appear in the other side's reads.
pub fn fake_modem_pair() -> (FakeModem, FakeModem) {
    let link = Arc::new(FakeLink {
        a_read: Arc::new(Mutex::new(VecDeque::new())),
        b_read: Arc::new(Mutex::new(VecDeque::new())),
    });
    let a = FakeModem {
        direction: Direction::A,
        link: link.clone(),
        read_pending: link.a_read.clone(),
    };
    let b = FakeModem {
        direction: Direction::B,
        link: link.clone(),
        read_pending: link.b_read.clone(),
    };
    (a, b)
}

impl SerialIo for FakeModem {
    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        // write to the peer's read queue
        let target = match self.direction {
            Direction::A => self.link.b_read.clone(),
            Direction::B => self.link.a_read.clone(),
        };
        let mut q = target.lock().unwrap();
        q.extend(bytes.iter());
        Ok(())
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        let mut q = self.read_pending.lock().unwrap();
        if q.len() < buf.len() {
            // treat short buffer as EOF (no data available synchronously)
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "not enough bytes in fake buffer",
            ));
        }
        for b in buf.iter_mut() {
            *b = q.pop_front().unwrap();
        }
        Ok(())
    }

    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut q = self.read_pending.lock().unwrap();
        let n = buf.len().min(q.len());
        for slot in buf.iter_mut().take(n) {
            *slot = q.pop_front().unwrap_or(0);
        }
        Ok(n)
    }
}

#[cfg(feature = "serial")]
pub mod real {
    //! Real serial port adapter (used by the `serial` feature).
    //!
    //! `serialport` clears `O_NONBLOCK` on its fd, which lets large `write(2)` calls
    //! sleep inside the kernel beyond the configured timeout. We restore
    //! `O_NONBLOCK` and drive `write`/`poll` with an absolute deadline so writes
    //! never block indefinitely or pin a Tokio worker for unbounded time.
    use super::SerialIo;
    use std::io;
    use std::time::{Duration, Instant};

    const WRITE_TIMEOUT: Duration = Duration::from_millis(1_500);

    pub struct SerialPort {
        _port: Box<dyn serialport::SerialPort>,
        #[cfg(unix)]
        fd: std::os::unix::io::RawFd,
    }

    impl SerialPort {
        pub fn open(port_name: &str, baud_rate: u32) -> io::Result<Self> {
            #[cfg(unix)]
            {
                use std::os::unix::io::AsRawFd;
                let native = serialport::new(port_name, baud_rate)
                    .timeout(Duration::from_millis(500))
                    .open_native()?;
                let fd = native.as_raw_fd();
                set_nonblocking_fd(fd)?;
                Ok(Self {
                    _port: Box::new(native),
                    fd,
                })
            }
            #[cfg(not(unix))]
            {
                let port = serialport::new(port_name, baud_rate)
                    .timeout(Duration::from_millis(500))
                    .open()?;
                Ok(Self { _port: port })
            }
        }
    }

    #[cfg(unix)]
    fn set_nonblocking_fd(fd: std::os::unix::io::RawFd) -> io::Result<()> {
        // SAFETY: fcntl on a valid open fd with integer commands only.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    fn nonblocking_write_deadline(fd: std::os::unix::io::RawFd, bytes: &[u8]) -> io::Result<()> {
        let deadline = Instant::now() + WRITE_TIMEOUT;
        let mut written = 0usize;
        while written < bytes.len() {
            let remaining = bytes.len() - written;
            // SAFETY: writing from a valid slice pointer for `remaining` bytes on owned fd.
            let n = unsafe {
                libc::write(
                    fd,
                    bytes[written..].as_ptr() as *const libc::c_void,
                    remaining,
                )
            };
            if n > 0 {
                written += n as usize;
                continue;
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "serial write returned 0",
                ));
            }
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if e.kind() != io::ErrorKind::WouldBlock {
                return Err(e);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "serial write timed out waiting for TX space",
                ));
            }
            let wait_ms = deadline
                .saturating_duration_since(now)
                .as_millis()
                .clamp(1, 100) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: pfd is a valid single-element stack pollfd; no pointers beyond it.
            let r = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
            if r > 0 {
                if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "serial write hangup/error",
                    ));
                }
            } else if r < 0 {
                let pe = io::Error::last_os_error();
                if pe.kind() != io::ErrorKind::Interrupted {
                    return Err(pe);
                }
            } else if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "serial write timed out in poll",
                ));
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    fn nonblocking_read_once(fd: std::os::unix::io::RawFd, buf: &mut [u8]) -> io::Result<usize> {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pfd is a valid single-element stack pollfd. 20ms poll tick keeps recv responsive.
        let r = unsafe { libc::poll(&mut pfd, 1, 20) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                return Ok(0);
            }
            return Err(e);
        }
        if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "serial link hangup",
            ));
        }
        if r == 0 || pfd.revents & libc::POLLIN == 0 {
            return Ok(0);
        }
        // SAFETY: reading into valid mutable buffer `buf` on owned fd (O_NONBLOCK set).
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::TimedOut
        ) {
            return Ok(0);
        }
        Err(e)
    }

    impl SerialIo for SerialPort {
        fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
            #[cfg(unix)]
            {
                nonblocking_write_deadline(self.fd, bytes)
            }
            #[cfg(not(unix))]
            {
                self._port.write_all(bytes)
            }
        }
        fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
            let deadline = Instant::now() + WRITE_TIMEOUT;
            let mut pos = 0usize;
            while pos < buf.len() {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "serial read_exact timeout",
                    ));
                }
                let n = self.read(&mut buf[pos..])?;
                if n > 0 {
                    pos += n;
                }
            }
            Ok(())
        }
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            #[cfg(unix)]
            {
                nonblocking_read_once(self.fd, buf)
            }
            #[cfg(not(unix))]
            {
                use std::io::Read;
                self._port.read(buf)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fake_modem_delivers_frames() {
        let (modem_a, modem_b) = fake_modem_pair();
        let mut sa = SerialTransport::new(modem_a, "test-a", 128);
        let mut sb = SerialTransport::new(modem_b, "test-b", 128);
        sa.send(b"hello").await.unwrap();
        let got = sb.recv().await.unwrap().unwrap();
        assert_eq!(got, b"hello");
    }

    #[tokio::test]
    async fn fake_modem_no_duplication() {
        let (modem_a, modem_b) = fake_modem_pair();
        let mut sa = SerialTransport::new(modem_a, "a", 128);
        let mut sb = SerialTransport::new(modem_b, "b", 128);
        sa.send(b"x").await.unwrap();
        sa.send(b"y").await.unwrap();
        assert_eq!(sb.recv().await.unwrap().unwrap(), b"x");
        assert_eq!(sb.recv().await.unwrap().unwrap(), b"y");
    }

    #[tokio::test]
    async fn partial_frame_across_delayed_reads_does_not_desync() {
        let (mut modem_a, modem_b) = fake_modem_pair();
        // Partial 4-byte length prefix arrives first.
        modem_a.write_all(&[5, 0]).unwrap();
        let mut sb = SerialTransport::new(modem_b, "b", 128);
        let handle = tokio::spawn(async move { sb.recv().await });
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        assert!(!handle.is_finished(), "recv must wait for full frame");
        // Remainder of length + part of body, then last byte.
        modem_a.write_all(&[0, 0, b'h', b'e']).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        modem_a.write_all(b"llo").unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .expect("recv completed before timeout")
            .expect("task joined")
            .expect("recv ok");
        assert_eq!(got, Some(b"hello".to_vec()));
    }

    #[tokio::test]
    async fn broken_pipe_maps_to_closed_transport_error() {
        struct Broken;
        impl SerialIo for Broken {
            fn write_all(&mut self, _: &[u8]) -> std::io::Result<()> {
                Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "hup"))
            }
            fn read_exact(&mut self, _: &mut [u8]) -> std::io::Result<()> {
                Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "hup"))
            }
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "hup"))
            }
        }
        let mut t = SerialTransport::new(Broken, "broken", 128);
        let err = tokio::time::timeout(std::time::Duration::from_secs(1), t.recv())
            .await
            .expect("returns promptly")
            .expect_err("closed error");
        assert_eq!(err, crate::TransportError::Closed);
    }

    #[tokio::test]
    async fn continuous_noise_stream_is_preemptible_by_tokio_timeout() {
        struct Noise;
        impl SerialIo for Noise {
            fn write_all(&mut self, _: &[u8]) -> std::io::Result<()> {
                Ok(())
            }
            fn read_exact(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
                buf.fill(0xFF);
                Ok(())
            }
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                buf.fill(0xFF);
                Ok(buf.len())
            }
        }
        let mut t = SerialTransport::new(Noise, "noise", 128);
        let res = tokio::time::timeout(std::time::Duration::from_millis(500), t.recv()).await;
        assert!(res.is_err(), "tokio timeout must preempt noise resync loop");
    }

    #[tokio::test]
    async fn oversize_noise_prefix_resyncs_to_valid_frame() {
        let (mut modem_a, modem_b) = fake_modem_pair();
        modem_a.write_all(&70_000u32.to_le_bytes()).unwrap();
        modem_a.write_all(b"noise").unwrap();
        let mut sb = SerialTransport::new(modem_b, "b", 128);
        let handle = tokio::spawn(async move { sb.recv().await });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let mut good = Vec::new();
        good.extend_from_slice(&5u32.to_le_bytes());
        good.extend_from_slice(b"world");
        modem_a.write_all(&good).unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .expect("recv completed")
            .expect("task joined")
            .expect("recv ok");
        assert_eq!(got, Some(b"world".to_vec()));
    }
}

#[cfg(all(test, feature = "serial", target_os = "linux"))]
mod pty_tests {
    use super::*;
    use std::fs::File;
    use std::os::fd::FromRawFd;
    use std::os::unix::io::RawFd;

    fn open_pty() -> (File, String) {
        // SAFETY: POSIX PTY allocation ioctls with valid pointers/fds; returns owned fd wrapped in File.
        unsafe {
            let master_fd: RawFd =
                libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
            assert!(master_fd >= 0, "posix_openpt failed");
            let master = File::from_raw_fd(master_fd);
            assert_eq!(libc::grantpt(master_fd), 0, "grantpt failed");
            assert_eq!(libc::unlockpt(master_fd), 0, "unlockpt failed");
            let mut n: libc::c_int = 0;
            assert_eq!(libc::ioctl(master_fd, libc::TIOCGPTN, &mut n), 0);
            let path = format!("/dev/pts/{n}");
            (master, path)
        }
    }

    #[test]
    fn large_write_to_stalled_pty_is_bounded_per_call() {
        let (master, slave_path) = open_pty();
        let mut port =
            crate::serial::real::SerialPort::open(&slave_path, 9600).expect("open real serial");
        let big = vec![0x55u8; 65_000];
        let mut saw_timeout_err = false;
        for _ in 0..10 {
            let start = std::time::Instant::now();
            let r = port.write_all(&big);
            assert!(
                start.elapsed() < std::time::Duration::from_secs(3),
                "single serial write_all call must be bounded, took {:?}",
                start.elapsed()
            );
            if r.is_err() {
                saw_timeout_err = true;
                break;
            }
        }
        drop(master);
        assert!(
            saw_timeout_err,
            "unread PTY must eventually fill and return bounded write error"
        );
    }

    #[tokio::test]
    async fn pty_master_close_maps_to_closed_transport_error() {
        let (master, slave_path) = open_pty();
        let port =
            crate::serial::real::SerialPort::open(&slave_path, 9600).expect("open real serial");
        let mut tr = SerialTransport::new(port, "pty-serial", 512);
        drop(master); // close PTY master -> hangup
        let res = tokio::time::timeout(std::time::Duration::from_secs(3), tr.recv()).await;
        match res {
            Ok(Err(TransportError::Closed)) => {}
            Ok(other) => panic!("expected Closed after master close, got {other:?}"),
            Err(_) => panic!("recv did not return Closed within 3s after PTY hangup"),
        }
    }
}

#[cfg(test)]
mod overreport_tests {
    use super::*;

    struct Overreport;
    impl SerialIo for Overreport {
        fn write_all(&mut self, _: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
        fn read_exact(&mut self, _: &mut [u8]) -> std::io::Result<()> {
            Ok(())
        }
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            Ok(buf.len() + 5)
        }
    }

    #[tokio::test]
    async fn serial_io_overreported_count_returns_error_not_panic() {
        let mut tr = SerialTransport::new(Overreport, "bad-driver", 512);
        let err = tokio::time::timeout(std::time::Duration::from_secs(2), tr.recv())
            .await
            .expect("returns promptly")
            .expect_err("overreport error");
        assert!(matches!(err, TransportError::Io(_)));
    }
}

#[cfg(test)]
mod wave5_serial_tests {
    use super::*;

    #[tokio::test]
    async fn plausible_oversize_mtu_length_prefix_cannot_swallow_valid_frames() {
        let (mut modem_a, modem_b) = fake_modem_pair();
        // Bogus plausible-under-65536 prefix of 60,000 bytes on a 256-byte MTU link.
        modem_a.write_all(&60_000u32.to_le_bytes()).unwrap();
        let mut sa = SerialTransport::new(modem_a, "a", 256);
        let mut sb = SerialTransport::new(modem_b, "b", 256);
        sa.send(b"real valid frame").await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_millis(4_000), sb.recv())
            .await
            .expect("valid frame delivered promptly despite bogus 60000 prefix")
            .unwrap()
            .unwrap();
        assert_eq!(got, b"real valid frame");

        // send over configured mtu rejected cleanly.
        assert!(sa.send(&[0u8; 300]).await.is_err());
    }

    #[tokio::test]
    async fn plausible_under_mtu_bitflip_prefix_cannot_stall_valid_frames() {
        let (mut modem_a, modem_b) = fake_modem_pair();
        // 150 ^ 0x40 = 214: a single-bit flip of a plausible frame length below MTU 256.
        modem_a.write_all(&214u32.to_le_bytes()).unwrap();
        let mut sa = SerialTransport::new(modem_a, "a", 256);
        let mut sb = SerialTransport::new(modem_b, "b", 256);
        sa.send(b"hello world").await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_millis(4_000), sb.recv())
            .await
            .expect("under-MTU bogus prefix must not stall valid frames behind it")
            .unwrap()
            .unwrap();
        assert_eq!(got, b"hello world");

        let (mut modem_c, modem_d) = fake_modem_pair();
        modem_c.write_all(&200u32.to_le_bytes()).unwrap();
        let mut sc = SerialTransport::new(modem_c, "c", 256);
        let mut sd = SerialTransport::new(modem_d, "d", 256);
        for i in 0..5u8 {
            sc.send(&[b'a' + i; 6]).await.unwrap();
        }
        for i in 0..5u8 {
            let got = tokio::time::timeout(std::time::Duration::from_millis(4_000), sd.recv())
                .await
                .expect("chain of valid frames behind bogus prefix delivered")
                .unwrap()
                .unwrap();
            assert_eq!(got, vec![b'a' + i; 6]);
        }
    }
}

#[cfg(test)]
mod wave9_serial_tests {
    use super::*;

    #[tokio::test]
    async fn partial_legit_frame_with_interior_chain_or_zero_tail_not_torn() {
        // H1: 200-byte payload frame whose interior contains a self-consistent chain
        // only if buffer ends at exactly 50 bytes.
        let (mut modem_a, modem_b) = fake_modem_pair();
        let mut sb = SerialTransport::new(modem_b, "b", 256);
        let mut frame = vec![0xAAu8; 200];
        frame[16..20].copy_from_slice(&26u32.to_le_bytes()); // wire[20..24] = 26
        let mut wire = Vec::from(200u32.to_le_bytes());
        wire.extend_from_slice(&frame);
        modem_a.write_all(&wire[..50]).unwrap();
        let early = tokio::time::timeout(std::time::Duration::from_millis(220), sb.recv()).await;
        assert!(
            early.is_err(),
            "must never emit phantom interior frame from partial legitimate frame, got {early:?}"
        );
        modem_a.write_all(&wire[50..]).unwrap();
        let full = tokio::time::timeout(std::time::Duration::from_millis(1_000), sb.recv())
            .await
            .expect("full frame delivered after remainder arrives")
            .unwrap()
            .unwrap();
        assert_eq!(full, frame);

        // H2: zero-padded payload tail must never emit 0-length phantom frames.
        let (mut modem_c, modem_d) = fake_modem_pair();
        let mut sd = SerialTransport::new(modem_d, "d", 256);
        let zeros = vec![0u8; 180];
        let mut zwire = Vec::from(180u32.to_le_bytes());
        zwire.extend_from_slice(&zeros);
        modem_c.write_all(&zwire[..60]).unwrap();
        let early_z = tokio::time::timeout(std::time::Duration::from_millis(220), sd.recv()).await;
        assert!(
            early_z.is_err(),
            "zero tail partial must not emit phantom, got {early_z:?}"
        );
        modem_c.write_all(&zwire[60..]).unwrap();
        let full_z = tokio::time::timeout(std::time::Duration::from_millis(1_000), sd.recv())
            .await
            .expect("full zero frame delivered")
            .unwrap()
            .unwrap();
        assert_eq!(full_z, zeros);
    }

    #[tokio::test]
    async fn bogus_prefix_recovery_still_works_after_bounded_age() {
        let (mut modem_a, modem_b) = fake_modem_pair();
        modem_a.write_all(&214u32.to_le_bytes()).unwrap();
        let mut sa = SerialTransport::new(modem_a, "a", 256);
        let mut sb = SerialTransport::new(modem_b, "b", 256);
        sa.send(b"ok-frame").await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_millis(4_000), sb.recv())
            .await
            .expect("bogus prefix recovers within 4s")
            .unwrap()
            .unwrap();
        assert_eq!(got, b"ok-frame");
    }
}

#[cfg(test)]
mod wave10_serial_tests {
    use super::*;

    #[tokio::test]
    async fn offset4_crafted_inner_length_survives_partial_pause() {
        let (mut modem_a, modem_b) = fake_modem_pair();
        let mut sb = SerialTransport::new(modem_b, "b", 256);
        let mut payload = vec![0xAAu8; 200];
        payload[0..4].copy_from_slice(&48u32.to_le_bytes());
        payload[4..52].fill(0x55);
        let mut wire = Vec::from(200u32.to_le_bytes());
        wire.extend_from_slice(&payload);
        modem_a.write_all(&wire[..56]).unwrap();
        let early = tokio::time::timeout(std::time::Duration::from_millis(220), sb.recv()).await;
        assert!(
            early.is_err(),
            "partial frame must not tear at 220ms, got {early:?}"
        );
        modem_a.write_all(&wire[56..]).unwrap();
        let full = tokio::time::timeout(std::time::Duration::from_millis(1_000), sb.recv())
            .await
            .expect("full frame delivered after pause")
            .unwrap()
            .unwrap();
        assert_eq!(full, payload);
    }

    #[tokio::test]
    async fn bogus_under_mtu_prefix_with_trailing_noise_and_trickle_recovers_liveness() {
        let (mut modem_a, modem_b) = fake_modem_pair();
        let mut prefix_and_valid = Vec::from(214u32.to_le_bytes());
        prefix_and_valid.extend_from_slice(&11u32.to_le_bytes());
        prefix_and_valid.extend_from_slice(b"hello world");
        prefix_and_valid.push(0x55); // one trailing stray noise byte breaks chain-to-end
        modem_a.write_all(&prefix_and_valid).unwrap();
        let mut sb = SerialTransport::new(modem_b, "b", 256);
        let t0 = std::time::Instant::now();
        let got = tokio::time::timeout(std::time::Duration::from_millis(4_000), sb.recv())
            .await
            .expect("bogus prefix with trailing noise must recover")
            .unwrap()
            .unwrap();
        assert_eq!(got, b"hello world");
        assert!(t0.elapsed() < std::time::Duration::from_secs(4));

        // Trickle of noise then post-noise valid frame: link must recover and deliver
        // subsequent valid frames within bounded time (never stuck forever on bogus prefix).
        let (mut m2, mb2) = fake_modem_pair();
        m2.write_all(&214u32.to_le_bytes()).unwrap();
        let mut sb2 = SerialTransport::new(mb2, "b2", 256);
        for _ in 0..80 {
            m2.write_all(&[0x77u8]).unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let mut sa2 = SerialTransport::new(m2, "a2", 256);
        sa2.send(b"after noise").await.unwrap();

        let collect = async {
            loop {
                if let Some(f) = sb2.recv().await.unwrap() {
                    if f == b"after noise" {
                        break;
                    }
                }
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), collect)
            .await
            .expect("must deliver valid post-noise frame after resync");
    }
}

#[cfg(test)]
mod wave11_serial_tests {
    use super::*;

    #[tokio::test]
    async fn ten_stalled_bogus_headers_do_not_multiply_episode_stall() {
        let (mut modem_a, modem_b) = fake_modem_pair();
        // N=10 contiguous len=200 headers, valid 100B frame, and 20B 0xFF tail that defeats chain-to-end.
        let mut stream = Vec::new();
        for _ in 0..10 {
            stream.extend_from_slice(&200u32.to_le_bytes());
        }
        let payload = vec![0x42u8; 100];
        stream.extend_from_slice(&100u32.to_le_bytes());
        stream.extend_from_slice(&payload);
        stream.extend_from_slice(&[0xFFu8; 20]);
        modem_a.write_all(&stream).unwrap();

        let mut sb = SerialTransport::new(modem_b, "b", 256);
        let t0 = std::time::Instant::now();
        let collect = async {
            loop {
                if let Some(f) = sb.recv().await.unwrap() {
                    if f == payload {
                        break;
                    }
                }
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(4), collect)
            .await
            .expect("10 stalled bogus headers must not stall valid delivery by N*1.5s");
        assert!(t0.elapsed() < std::time::Duration::from_secs(4));
    }

    #[tokio::test]
    async fn partial_frame_pause_1_2s_completes_byte_exact_live_recv() {
        let (mut modem_a, modem_b) = fake_modem_pair();
        let mut frame = vec![0x33u8; 200];
        frame[0] = 0x55;
        let mut wire = Vec::from(200u32.to_le_bytes());
        wire.extend_from_slice(&frame);
        let writer = tokio::spawn(async move {
            modem_a.write_all(&wire[..104]).unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(1_200)).await;
            modem_a.write_all(&wire[104..]).unwrap();
        });
        let mut sb = SerialTransport::new(modem_b, "b", 256);
        let got = tokio::time::timeout(std::time::Duration::from_secs(3), sb.recv())
            .await
            .expect("partial frame completing at 1.2s must be delivered intact")
            .unwrap()
            .unwrap();
        writer.await.unwrap();
        assert_eq!(got, frame);
    }
}

#[cfg(test)]
mod wave12_serial_tests {
    use super::*;

    #[tokio::test]
    async fn slow_continuous_1200baud_trickle_frame_completes_exact() {
        let (mut modem_a, modem_b) = fake_modem_pair();
        let payload = vec![0x5Au8; 256];
        let mut wire = Vec::from(256u32.to_le_bytes());
        wire.extend_from_slice(&payload);
        let writer = tokio::spawn(async move {
            for b in wire {
                modem_a.write_all(&[b]).unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(8)).await;
            }
        });
        let mut sb = SerialTransport::new(modem_b, "b", 256);
        let got = tokio::time::timeout(std::time::Duration::from_secs(4), sb.recv())
            .await
            .expect("slow continuous ~1200 baud frame must not be torn")
            .unwrap()
            .unwrap();
        writer.await.unwrap();
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn multi_pause_frame_with_total_span_over_1_5s_completes_exact() {
        let (mut modem_a, modem_b) = fake_modem_pair();
        let payload: Vec<u8> = (0..200u16).map(|i| (i % 251) as u8).collect();
        let mut wire = Vec::from(200u32.to_le_bytes());
        wire.extend_from_slice(&payload);
        let writer = tokio::spawn(async move {
            modem_a.write_all(&wire[..53]).unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(550)).await;
            modem_a.write_all(&wire[53..104]).unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(550)).await;
            modem_a.write_all(&wire[104..155]).unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(550)).await;
            modem_a.write_all(&wire[155..]).unwrap();
        });
        let mut sb = SerialTransport::new(modem_b, "b", 256);
        let got = tokio::time::timeout(std::time::Duration::from_secs(4), sb.recv())
            .await
            .expect("multi-pause frame (3x550ms pauses, 1.65s span) must complete exact")
            .unwrap()
            .unwrap();
        writer.await.unwrap();
        assert_eq!(got, payload);
    }
}
