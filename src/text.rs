//! What a confined program prints, made safe for the person's terminal.
//!
//! A terminal obeys control characters: they can hide text, rewrite what is
//! already on the screen or change the window's title. The program in the
//! cell is not trusted, so only its text goes through.

use std::io::{self, Read, Write};

/// Removes control characters and terminal commands from a stream of UTF-8.
#[derive(Debug, Default)]
pub struct Cleaner {
    state: State,
    /// The first bytes of a character whose end has not come yet.
    partial: Vec<u8>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum State {
    #[default]
    Text,
    /// After the escape character.
    Escape,
    /// In a command such as a colour, up to its last letter.
    Command,
    /// In a string for the terminal, such as a title, up to its end.
    Title,
    /// In such a string, after an escape character.
    TitleEscape,
}

impl Cleaner {
    /// The text of `bytes`, which go on where the last ones ended. Bytes
    /// that are no character are left out: some terminals obey them.
    pub fn clean(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.partial.extend_from_slice(bytes);
        let bytes = std::mem::take(&mut self.partial);
        let mut rest = bytes.as_slice();
        let mut out = String::with_capacity(rest.len());
        loop {
            match std::str::from_utf8(rest) {
                Ok(text) => {
                    self.text(text, &mut out);
                    break;
                }
                Err(e) => {
                    let (good, bad) = rest.split_at(e.valid_up_to());
                    self.text(std::str::from_utf8(good).unwrap_or_default(), &mut out);
                    match e.error_len() {
                        Some(length) => rest = &bad[length..],
                        None => {
                            self.partial = bad.to_vec();
                            break;
                        }
                    }
                }
            }
        }
        out.into_bytes()
    }

    fn text(&mut self, text: &str, out: &mut String) {
        for c in text.chars() {
            self.state = match (self.state, c) {
                (State::Title, '\x07' | '\u{9c}') | (State::TitleEscape, _) => State::Text,
                (State::Title, '\x1b') => State::TitleEscape,
                (State::Title, _) => State::Title,
                (_, '\x1b') => State::Escape,
                // The same commands in one character.
                (_, '\u{9b}') | (State::Escape, '[') => State::Command,
                (_, '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}')
                | (State::Escape, ']' | 'P' | 'X' | '^' | '_') => State::Title,
                (State::Text, _) => {
                    if c == '\n' || c == '\t' || !(c.is_control() || turns_text(c)) {
                        out.push(c);
                    }
                    State::Text
                }
                // What stands between the escape character and the last one.
                (State::Escape, ' '..='/') => State::Escape,
                (State::Command, ' '..='?') => State::Command,
                (State::Escape | State::Command, _) => State::Text,
            };
        }
    }
}

/// Characters that change the direction of the text around them, and so can
/// show it in another order than it has.
fn turns_text(c: char) -> bool {
    matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Copies the text of `from` to `to` until `from` ends. It keeps reading
/// when `to` is gone, so that the program is not stopped by a full pipe.
pub fn copy_text(mut from: impl Read, mut to: impl Write) {
    let mut cleaner = Cleaner::default();
    let mut buffer = [0_u8; 8192];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return,
            Ok(read) => {
                let _ = to.write_all(&cleaner.clean(&buffer[..read]));
                let _ = to.flush();
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// `message` without control characters.
pub fn printable(message: &str) -> String {
    String::from_utf8_lossy(&Cleaner::default().clean(message.as_bytes())).into_owned()
}

#[cfg(test)]
mod tests {
    use super::Cleaner;

    #[test]
    fn only_text_reaches_the_terminal() {
        let cases: [(&[u8], &[u8]); 11] = [
            (b"plain\ttext\n", b"plain\ttext\n"),
            (b"\x1b[31mred\x1b[0m", b"red"),
            (b"a\x1b]0;new title\x07b", b"ab"),
            (b"a\x1b]52;c;ZXZpbA==\x1b\\b", b"ab"),
            (b"over\rwritten\x08", b"overwritten"),
            (b"\x1b(Btext", b"text"),
            (b"a\xc2\x9b31mred", b"ared"),
            (b"a\x9b31m", b"a31m"),
            (b"a\xc2\x9d0;title\xc2\x9cb", b"ab"),
            ("a\u{202e}b".as_bytes(), b"ab"),
            (
                "\u{17e}od\u{17e}iai".as_bytes(),
                "\u{17e}od\u{17e}iai".as_bytes(),
            ),
        ];
        for (raw, clean) in cases {
            assert_eq!(Cleaner::default().clean(raw), clean, "{raw:?}");
            // The same, one byte at a time.
            let mut cleaner = Cleaner::default();
            let slowly: Vec<u8> = raw.iter().flat_map(|b| cleaner.clean(&[*b])).collect();
            assert_eq!(slowly, clean, "{raw:?} byte by byte");
        }
    }
}
