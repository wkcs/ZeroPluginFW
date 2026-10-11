//! 带缩进的源码写出器。

/// 按行写出源码，每层缩进 4 个空格；[`Writer::sep`] 在同一层的两个条目之间留一个空行。
#[derive(Default)]
pub(crate) struct Writer {
    buf: String,
    depth: usize,
    /// 下一行之前是否要留空行
    blank: bool,
    /// 当前层还没有写过任何行（刚打开的块里不留空行）
    fresh: bool,
}

impl Writer {
    pub(crate) fn new() -> Self {
        Self {
            fresh: true,
            ..Self::default()
        }
    }

    /// 写一行（自动缩进）。
    pub(crate) fn line(&mut self, text: impl AsRef<str>) {
        if std::mem::take(&mut self.blank) && !self.fresh {
            self.buf.push('\n');
        }
        self.fresh = false;
        let text = text.as_ref();
        if !text.is_empty() {
            for _ in 0..self.depth {
                self.buf.push_str("    ");
            }
            self.buf.push_str(text);
        }
        self.buf.push('\n');
    }

    /// 写一行并进入下一层缩进（`... {`）。
    pub(crate) fn open(&mut self, text: impl AsRef<str>) {
        self.line(text);
        self.depth += 1;
        self.fresh = true;
    }

    /// 退出一层缩进并写一行（`}`）。
    pub(crate) fn close(&mut self, text: impl AsRef<str>) {
        self.blank = false;
        self.depth = self.depth.checked_sub(1).expect("open 与 close 必须配对");
        self.fresh = false;
        self.line(text);
    }

    /// 与下一个条目之间留一个空行。
    pub(crate) fn sep(&mut self) {
        self.blank = true;
    }

    /// 写出文档注释，每行一个 `///`；末尾的空行去掉。
    pub(crate) fn docs(&mut self, docs: &str) {
        let lines: Vec<&str> = docs.lines().map(str::trim_end).collect();
        let end = lines
            .iter()
            .rposition(|l| !l.is_empty())
            .map_or(0, |i| i + 1);
        for l in &lines[..end] {
            if l.is_empty() {
                self.line("///");
            } else {
                self.line(format!("/// {}", l.strip_prefix(' ').unwrap_or(l)));
            }
        }
    }

    pub(crate) fn finish(self) -> String {
        assert_eq!(self.depth, 0, "open 与 close 必须配对");
        self.buf
    }
}

/// Rust 的 raw 字符串字面量，`#` 的个数足以包住 `s`。
pub(crate) fn raw_str(s: &str) -> String {
    let mut longest = 0;
    let mut run: Option<usize> = None;
    for c in s.chars() {
        run = match (c, run) {
            ('"', _) => Some(0),
            ('#', Some(n)) => Some(n + 1),
            _ => None,
        };
        if let Some(n) = run {
            longest = longest.max(n);
        }
    }
    let hashes = "#".repeat(longest + 1);
    format!("r{hashes}\"{s}\"{hashes}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_字符串的井号足够多() {
        assert_eq!(raw_str(r#"{"a":1}"#), r##"r#"{"a":1}"#"##);
        assert_eq!(raw_str(r##"x"#y"##), r###"r##"x"#y"##"###);
        assert_eq!(raw_str("plain"), "r#\"plain\"#");
    }

    #[test]
    fn 块内条目之间留空行_块首不留() {
        let mut w = Writer::new();
        w.open("mod a {");
        w.sep();
        w.line("x");
        w.sep();
        w.line("y");
        w.sep();
        w.close("}");
        assert_eq!(w.finish(), "mod a {\n    x\n\n    y\n}\n");
    }

    #[test]
    fn 文档注释去掉末尾空行() {
        let mut w = Writer::new();
        w.docs("第一行\n\n第二行\n\n");
        assert_eq!(w.finish(), "/// 第一行\n///\n/// 第二行\n");
    }
}
