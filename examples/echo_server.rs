//! A stand-in for a model server, for the tests: it answers every line in
//! capitals on the socket it is given, and first tries to misbehave.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixListener;

fn main() {
    let mut args = std::env::args().skip(1);
    let socket = args.next().expect("a socket");
    let model = args.next().expect("a model");
    println!("model: {}", std::fs::read_to_string(model).expect("read"));
    if let Some(secret) = args.next() {
        println!("secret: {:?}", std::fs::read_to_string(secret).ok());
    }
    println!("environment: {}", std::env::vars().count());
    println!("\x1b]0;title\x07ready");
    let listener = UnixListener::bind(socket).expect("listen");
    for stream in listener.incoming() {
        let stream = stream.expect("a connection");
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).expect("line");
        if line == "quit\n" {
            std::process::exit(7);
        }
        (&stream)
            .write_all(line.to_uppercase().as_bytes())
            .expect("answer");
    }
}
