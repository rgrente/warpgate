//! Async `AF_VSOCK` listener and stream primitives for Kata microVM host<->guest transport.
#![allow(deprecated)]

use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Wildcard CID for binding an `AF_VSOCK` listener inside a guest or host.
pub const VMADDR_CID_ANY: u32 = libc::VMADDR_CID_ANY;
/// Well-known CID of the host hypervisor from inside a guest microVM.
pub const VMADDR_CID_HOST: u32 = libc::VMADDR_CID_HOST;

/// Default guest `AF_VSOCK` port for the single-shot control handshake + CDP pipe.
pub const DEFAULT_CONTROL_VSOCK_PORT: u32 = 3127;
/// Default host `AF_VSOCK` port for guest-to-host egress proxy connections.
pub const DEFAULT_EGRESS_VSOCK_PORT: u32 = 3129;
/// Default guest `AF_VSOCK` port for WRBI v2 framed H.264 Access Unit streaming.
pub const DEFAULT_MEDIA_VSOCK_PORT: u32 = 3130;
/// Default guest `AF_VSOCK` port for host-initiated controlled file-transfer RPCs.
pub const DEFAULT_FILE_TRANSFER_VSOCK_PORT: u32 = 3131;

/// Async `AF_VSOCK` stream backed by Tokio's `AsyncFd`.
#[derive(Debug)]
pub struct VsockStream {
    inner: AsyncFd<OwnedFd>,
}

impl VsockStream {
    /// Connects to `(cid, port)` over `AF_VSOCK` (`SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC`).
    pub async fn connect(cid: u32, port: u32) -> io::Result<Self> {
        let fd = create_vsock_fd()?;
        let mut addr: libc::sockaddr_vm = unsafe { zeroed() };
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_port = port;
        addr.svm_cid = cid;

        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        let async_fd = AsyncFd::new(fd)?;
        if rc == 0 {
            return Ok(Self { inner: async_fd });
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(err);
        }

        let mut guard = async_fd.writable().await?;
        guard.retain_ready();
        let mut so_err: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                async_fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut so_err).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        if so_err != 0 {
            return Err(io::Error::from_raw_os_error(so_err));
        }
        Ok(Self { inner: async_fd })
    }

    fn from_owned_fd(fd: OwnedFd) -> io::Result<Self> {
        Ok(Self {
            inner: AsyncFd::new(fd)?,
        })
    }
}

impl AsyncRead for VsockStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut guard = match self.inner.poll_read_ready(cx) {
                Poll::Ready(Ok(guard)) => guard,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            };

            let unfilled = buf.initialize_unfilled();
            let rc = unsafe {
                libc::read(
                    self.inner.as_raw_fd(),
                    unfilled.as_mut_ptr().cast::<libc::c_void>(),
                    unfilled.len(),
                )
            };
            if rc >= 0 {
                buf.advance(rc as usize);
                return Poll::Ready(Ok(()));
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return Poll::Ready(Err(err));
        }
    }
}

impl AsyncWrite for VsockStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = match self.inner.poll_write_ready(cx) {
                Poll::Ready(Ok(guard)) => guard,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            };

            let rc = unsafe {
                libc::write(
                    self.inner.as_raw_fd(),
                    buf.as_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if rc >= 0 {
                return Poll::Ready(Ok(rc as usize));
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return Poll::Ready(Err(err));
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let rc = unsafe { libc::shutdown(self.inner.as_raw_fd(), libc::SHUT_WR) };
        if rc == 0 {
            Poll::Ready(Ok(()))
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOTCONN) {
                Poll::Ready(Ok(()))
            } else {
                Poll::Ready(Err(err))
            }
        }
    }
}

/// Async `AF_VSOCK` listener backed by Tokio's `AsyncFd`.
#[derive(Debug)]
pub struct VsockListener {
    inner: AsyncFd<OwnedFd>,
}

impl VsockListener {
    /// Binds an `AF_VSOCK` listener on `(cid, port)`.
    pub fn bind(cid: u32, port: u32) -> io::Result<Self> {
        let fd = create_vsock_fd()?;
        let mut addr: libc::sockaddr_vm = unsafe { zeroed() };
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_port = port;
        addr.svm_cid = cid;

        let bind_rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        if bind_rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let listen_rc = unsafe { libc::listen(fd.as_raw_fd(), 128) };
        if listen_rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            inner: AsyncFd::new(fd)?,
        })
    }

    /// Accepts one incoming `AF_VSOCK` connection and returns `(stream, peer_cid)`.
    pub async fn accept(&self) -> io::Result<(VsockStream, u32)> {
        loop {
            let mut guard = self.inner.readable().await?;
            let mut peer: libc::sockaddr_vm = unsafe { zeroed() };
            let mut len = size_of::<libc::sockaddr_vm>() as libc::socklen_t;
            let conn_fd = unsafe {
                libc::accept4(
                    self.inner.as_raw_fd(),
                    (&raw mut peer).cast::<libc::sockaddr>(),
                    &raw mut len,
                    libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                )
            };
            if conn_fd >= 0 {
                let owned = unsafe { OwnedFd::from_raw_fd(conn_fd) };
                return Ok((VsockStream::from_owned_fd(owned)?, peer.svm_cid));
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return Err(err);
        }
    }
}

fn create_vsock_fd() -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(
            libc::AF_VSOCK,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
