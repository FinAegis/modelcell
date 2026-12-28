//! Passes connections from an address of this computer to the program's
//! socket, so that ordinary programs and a browser can use it.

use std::io;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

/// The most connections at once. More are closed at once.
const MOST: usize = 64;

/// Serves `listener` in the background until the program ends.
pub fn serve(listener: TcpListener, socket: PathBuf) {
    thread::spawn(move || {
        let open = Arc::new(AtomicUsize::new(0));
        for client in listener.incoming().flatten() {
            if open.fetch_add(1, Ordering::SeqCst) >= MOST {
                open.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let (socket, open) = (socket.clone(), Arc::clone(&open));
            thread::spawn(move || {
                let _ = pass(&client, &socket);
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
}

/// Copies both ways until both sides have ended.
fn pass(client: &TcpStream, socket: &Path) -> io::Result<()> {
    let server = UnixStream::connect(socket)?;
    client.set_nodelay(true)?;
    thread::scope(|scope| {
        scope.spawn(|| {
            let _ = io::copy(&mut &*client, &mut &server);
            let _ = server.shutdown(Shutdown::Write);
        });
        let _ = io::copy(&mut &server, &mut &*client);
        // The answer is complete, so the other direction ends too.
        let _ = client.shutdown(Shutdown::Both);
        let _ = server.shutdown(Shutdown::Both);
    });
    Ok(())
}
