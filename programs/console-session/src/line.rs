//! Canonical-mode TTY line discipline for interactive `/bin/nu` shell sessions.
//!
//! `/bin/nu` reads canonical lines from `wasi:cli/stdin` without local echo or
//! line editing, and the compositor's [`Terminal`](helios_compositor_render::term::Terminal)
//! is a plain character grid that obeys every `\x08` byte unconditionally.
//! Buffering uncommitted input here keeps erase semantics (`\x08`, `\x7f`,
//! `Ctrl+U`, `Ctrl+W`) strictly bounded by the current line so Backspace never
//! walks the cursor left over the shell prompt, and delivers clean UTF-8 lines
//! to the child shell's stdin.

use helios_compositor_render::font;

/// Ordered side effect produced while feeding raw keystroke bytes into
/// [`ShellLineDiscipline`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ShellInputAction {
    /// Terminal display bytes to emit over `TtyServerMsg::Output`.
    Echo(Vec<u8>),
    /// Canonical UTF-8 bytes to write to the child shell's stdin.
    Stdin(Vec<u8>),
    /// `Ctrl+D` on an empty line buffer: close the child shell's stdin.
    Eof,
}

/// Canonical (`ICANON | ECHO | ECHOE | ECHOK`) line discipline for an active
/// interactive shell.
///
/// Every character pushed onto `buf` corresponds to exactly one character cell
/// echoed to the terminal (`font::is_printable(ch)` occupies one cell, and
/// `'\t'` is echoed as one space cell), so popping one `char` always pairs with
/// one `\x08 \x08` erase sequence.
#[derive(Debug, Default)]
pub(crate) struct ShellLineDiscipline {
    buf: String,
    pending_utf8: Vec<u8>,
    pending_cr: bool,
}

impl ShellLineDiscipline {
    /// Feeds raw bytes from `TtyClientMsg::Input` and returns the echo, stdin,
    /// and EOF actions to apply in order.
    pub(crate) fn feed(&mut self, bytes: &[u8]) -> Vec<ShellInputAction> {
        let mut actions = Vec::new();
        let mut echo = Vec::new();

        self.pending_utf8.extend_from_slice(bytes);
        loop {
            match core::str::from_utf8(&self.pending_utf8) {
                Ok(_) => {
                    let raw = core::mem::take(&mut self.pending_utf8);
                    let text = core::str::from_utf8(&raw).expect("validated UTF-8 buffer");
                    for ch in text.chars() {
                        self.handle_char(ch, &mut echo, &mut actions);
                    }
                    break;
                }
                Err(error) => {
                    let valid = error.valid_up_to();
                    if valid > 0 {
                        let prefix: Vec<u8> = self.pending_utf8.drain(..valid).collect();
                        let text = core::str::from_utf8(&prefix).expect("validated UTF-8 prefix");
                        for ch in text.chars() {
                            self.handle_char(ch, &mut echo, &mut actions);
                        }
                    }
                    match error.error_len() {
                        // Incomplete multi-byte UTF-8 sequence at the tail; wait for more bytes.
                        None => break,
                        // Discard invalid byte(s) so subsequent valid input continues cleanly.
                        Some(invalid_len) => {
                            self.pending_utf8.drain(..invalid_len);
                        }
                    }
                }
            }
        }

        flush_echo(&mut echo, &mut actions);
        actions
    }

    fn handle_char(&mut self, ch: char, echo: &mut Vec<u8>, actions: &mut Vec<ShellInputAction>) {
        if ch == '\n' && self.pending_cr {
            self.pending_cr = false;
            return;
        }
        self.pending_cr = ch == '\r';

        match ch {
            '\r' | '\n' => {
                echo.extend_from_slice(b"\r\n");
                flush_echo(echo, actions);
                let mut line = core::mem::take(&mut self.buf).into_bytes();
                line.push(b'\n');
                actions.push(ShellInputAction::Stdin(line));
            }
            '\x08' | '\x7f' => {
                if self.buf.pop().is_some() {
                    echo.extend_from_slice(b"\x08 \x08");
                }
            }
            '\x03' => {
                self.buf.clear();
                echo.extend_from_slice(b"^C\r\n");
                flush_echo(echo, actions);
                actions.push(ShellInputAction::Stdin(vec![b'\n']));
            }
            '\x04' => {
                flush_echo(echo, actions);
                if self.buf.is_empty() {
                    actions.push(ShellInputAction::Eof);
                } else {
                    let line = core::mem::take(&mut self.buf).into_bytes();
                    actions.push(ShellInputAction::Stdin(line));
                }
            }
            '\x15' => {
                while self.buf.pop().is_some() {
                    echo.extend_from_slice(b"\x08 \x08");
                }
            }
            '\x17' => {
                while self
                    .buf
                    .chars()
                    .next_back()
                    .is_some_and(|c| c == ' ' || c == '\t')
                {
                    self.buf.pop();
                    echo.extend_from_slice(b"\x08 \x08");
                }
                while self
                    .buf
                    .chars()
                    .next_back()
                    .is_some_and(|c| c != ' ' && c != '\t')
                {
                    self.buf.pop();
                    echo.extend_from_slice(b"\x08 \x08");
                }
            }
            '\t' => {
                self.buf.push('\t');
                echo.push(b' ');
            }
            ch if font::is_printable(ch) => {
                self.buf.push(ch);
                let mut utf8 = [0_u8; 4];
                echo.extend_from_slice(ch.encode_utf8(&mut utf8).as_bytes());
            }
            _ => {}
        }
    }
}

fn flush_echo(echo: &mut Vec<u8>, actions: &mut Vec<ShellInputAction>) {
    if !echo.is_empty() {
        actions.push(ShellInputAction::Echo(core::mem::take(echo)));
    }
}

#[cfg(test)]
mod tests {
    use helios_compositor_render::term::{Cell, Terminal};

    use super::*;

    fn row_text(terminal: &Terminal, row: usize) -> String {
        terminal
            .visible_row(row)
            .iter()
            .map(Cell::character)
            .collect()
    }

    fn apply_to_terminal(
        discipline: &mut ShellLineDiscipline,
        terminal: &mut Terminal,
        input: &[u8],
    ) -> (Vec<Vec<u8>>, bool) {
        let mut stdin_chunks = Vec::new();
        let mut eof = false;
        for action in discipline.feed(input) {
            match action {
                ShellInputAction::Echo(bytes) => terminal.write(&bytes),
                ShellInputAction::Stdin(bytes) => stdin_chunks.push(bytes),
                ShellInputAction::Eof => eof = true,
            }
        }
        (stdin_chunks, eof)
    }

    #[test]
    fn backspace_at_empty_prompt_does_not_walk_cursor_over_prompt() {
        let mut discipline = ShellLineDiscipline::default();
        let mut terminal = Terminal::new(40, 4);
        terminal.write(b"helios$ ");
        assert_eq!(terminal.cursor(), (8, 0));

        assert!(discipline.feed(b"\x08\x08\x7f\x7f").is_empty());
        assert_eq!(row_text(&terminal, 0), "helios$ ");
        assert_eq!(terminal.cursor(), (8, 0));

        let (stdin, eof) = apply_to_terminal(&mut discipline, &mut terminal, b"echo ok\n");
        assert!(!eof);
        assert_eq!(stdin, vec![b"echo ok\n".to_vec()]);
        assert_eq!(row_text(&terminal, 0), "helios$ echo ok");
        assert_eq!(terminal.cursor(), (0, 1));
    }

    #[test]
    fn backspace_erases_only_typed_characters_and_stops_at_prompt() {
        let mut discipline = ShellLineDiscipline::default();
        let mut terminal = Terminal::new(40, 4);
        terminal.write(b"helios$ ");

        let (stdin, _) = apply_to_terminal(&mut discipline, &mut terminal, b"abc");
        assert!(stdin.is_empty());
        assert_eq!(row_text(&terminal, 0), "helios$ abc");
        assert_eq!(terminal.cursor(), (11, 0));

        // Five backspaces (mixing BS and DEL) erase only the 3 typed characters.
        let (stdin, _) = apply_to_terminal(&mut discipline, &mut terminal, b"\x08\x7f\x08\x08\x7f");
        assert!(stdin.is_empty());
        assert_eq!(row_text(&terminal, 0), "helios$    ");
        assert_eq!(terminal.cursor(), (8, 0));

        // Typing afterwards begins cleanly right after the prompt and submits only the edited text.
        let (stdin, _) = apply_to_terminal(&mut discipline, &mut terminal, b"ls\n");
        assert_eq!(stdin, vec![b"ls\n".to_vec()]);
        assert_eq!(row_text(&terminal, 0), "helios$ ls ");
        assert_eq!(terminal.cursor(), (0, 1));
    }

    #[test]
    fn multibyte_utf8_and_cjk_backspace_erases_whole_characters() {
        let mut discipline = ShellLineDiscipline::default();
        let mut terminal = Terminal::new(40, 4);
        terminal.write(b"helios$ ");

        // Split a 3-byte Chinese character across two input frames, then append Japanese and Korean.
        let zh = "中".as_bytes();
        let (stdin, _) = apply_to_terminal(&mut discipline, &mut terminal, &zh[..1]);
        assert!(stdin.is_empty());
        assert_eq!(terminal.cursor(), (8, 0));

        let mut rest = zh[1..].to_vec();
        rest.extend_from_slice("日한".as_bytes());
        let (stdin, _) = apply_to_terminal(&mut discipline, &mut terminal, &rest);
        assert!(stdin.is_empty());
        assert_eq!(row_text(&terminal, 0), "helios$ 中日한");
        assert_eq!(terminal.cursor(), (11, 0));

        // Erase Korean and Japanese, leaving Chinese intact, then replace with all three scripts.
        let (stdin, _) = apply_to_terminal(&mut discipline, &mut terminal, b"\x08\x7f");
        assert!(stdin.is_empty());
        assert_eq!(row_text(&terminal, 0), "helios$ 中  ");
        assert_eq!(terminal.cursor(), (9, 0));

        // Erase the remaining character plus extra stray backspaces: stops at prompt column 8.
        let (stdin, _) = apply_to_terminal(&mut discipline, &mut terminal, b"\x08\x08\x08");
        assert!(stdin.is_empty());
        assert_eq!(row_text(&terminal, 0), "helios$    ");
        assert_eq!(terminal.cursor(), (8, 0));

        let (stdin, _) = apply_to_terminal(
            &mut discipline,
            &mut terminal,
            "echo 中文 日本語 한국어\n".as_bytes(),
        );
        assert_eq!(stdin, vec!["echo 中文 日本語 한국어\n".as_bytes().to_vec()]);
    }

    #[test]
    fn ctrl_u_ctrl_w_and_tab_respect_the_prompt_boundary() {
        let mut discipline = ShellLineDiscipline::default();
        let mut terminal = Terminal::new(40, 4);
        terminal.write(b"helios$ ");

        apply_to_terminal(&mut discipline, &mut terminal, b"echo\thello  ");
        assert_eq!(terminal.cursor(), (20, 0));

        // Ctrl+W erases trailing spaces and `hello`.
        apply_to_terminal(&mut discipline, &mut terminal, b"\x17");
        assert_eq!(terminal.cursor(), (13, 0));

        // Ctrl+W again erases the tab and `echo`, stopping at the prompt.
        apply_to_terminal(&mut discipline, &mut terminal, b"\x17\x17");
        assert_eq!(terminal.cursor(), (8, 0));
        assert!(row_text(&terminal, 0).starts_with("helios$ "));

        // Ctrl+U erases the entire buffered line and never walks past the prompt.
        apply_to_terminal(
            &mut discipline,
            &mut terminal,
            "pwd 日本語\x15\x15".as_bytes(),
        );
        assert_eq!(terminal.cursor(), (8, 0));
        assert!(row_text(&terminal, 0).starts_with("helios$ "));
    }

    #[test]
    fn ctrl_c_ctrl_d_crlf_and_control_bytes_follow_canonical_semantics() {
        let mut discipline = ShellLineDiscipline::default();
        let mut terminal = Terminal::new(40, 4);
        terminal.write(b"helios$ ");

        // Stray control bytes (BEL, ESC, NUL) are neither echoed nor buffered.
        assert!(discipline.feed(b"\x07\x1b\x00").is_empty());
        assert_eq!(terminal.cursor(), (8, 0));

        // Ctrl+C discards the uncommitted line, echoes ^C\r\n, and triggers a fresh prompt.
        let (stdin, eof) = apply_to_terminal(&mut discipline, &mut terminal, b"typo\x03");
        assert!(!eof);
        assert_eq!(stdin, vec![b"\n".to_vec()]);
        assert_eq!(row_text(&terminal, 0), "helios$ typo^C");
        assert_eq!(terminal.cursor(), (0, 1));
        assert!(discipline.feed(b"\x08").is_empty());

        // Split CRLF submits exactly one line.
        terminal.write(b"helios$ ");
        let (stdin1, _) = apply_to_terminal(&mut discipline, &mut terminal, b"pwd\r");
        let (stdin2, _) = apply_to_terminal(&mut discipline, &mut terminal, b"\n");
        assert_eq!(stdin1, vec![b"pwd\n".to_vec()]);
        assert!(stdin2.is_empty());

        // Ctrl+D flushes a non-empty buffer without newline, then signals EOF when empty.
        let (stdin, eof) = apply_to_terminal(&mut discipline, &mut terminal, b"tail\x04");
        assert!(!eof);
        assert_eq!(stdin, vec![b"tail".to_vec()]);
        let (stdin, eof) = apply_to_terminal(&mut discipline, &mut terminal, b"\x04");
        assert!(eof);
        assert!(stdin.is_empty());
    }
}
