//! Reads what a scheduled task starts from the registry value `Actions`, for tasks that the Task
//! Scheduler does not show.
//!
//! Microsoft does not document the format. This follows the published analysis at
//! <https://github.com/GDATAAdvancedAnalytics/winreg-tasks>. Anything unexpected gives `None`, and
//! the task then counts as unreadable, never as harmless.

/// The permissions of the task were removed. Nothing does that by accident.
pub const NO_RIGHTS: &str = "its permissions were removed";
/// The registry marks the task so that the Task Scheduler skips it.
pub const NO_INDEX: &str = "it is marked as not to be shown";
/// Only a name is left, for example after a Windows upgrade.
pub const LEFTOVER: &str = "a leftover: Windows has nothing to start for it";
/// The COM class that it names does not exist, so it starts nothing at the moment.
pub const NO_CLASS: &str = "it is not listed, and the component it names is not installed";
/// It is in the registry, but not in the list of the Task Scheduler.
pub const NOT_LISTED: &str = "the Task Scheduler does not list it";
/// The same, and its commands are in a form that this module does not know.
pub const UNREADABLE: &str = "the Task Scheduler does not list it, and what it starts could not be read";

/// One thing that a task does.
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    Command(String),
    /// The ID of a COM class, with braces.
    Class(String),
    /// Sends an email or shows a message. Windows no longer does either.
    Message,
}

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2)?.first_chunk().map(|b| u16::from_le_bytes(*b))
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4)?.first_chunk().map(|b| u32::from_le_bytes(*b))
    }

    /// A length in bytes, then UTF-16 text.
    fn text(&mut self) -> Option<String> {
        let len = usize::try_from(self.u32()?).ok()?;
        let (units, odd) = self.take(len)?.as_chunks::<2>();
        odd.is_empty().then(|| {
            let units: Vec<u16> = units.iter().map(|b| u16::from_le_bytes(*b)).collect();
            String::from_utf16_lossy(&units).trim_end_matches('\0').to_owned()
        })
    }

    fn class(&mut self) -> Option<String> {
        let b: &[u8; 16] = self.take(16)?.first_chunk()?;
        let n = u128::from_le_bytes(*b);
        let (a, b2, c) = (n as u32, (n >> 32) as u16, (n >> 48) as u16);
        let tail = u64::from_be_bytes(((n >> 64) as u64).to_le_bytes());
        Some(format!("{{{a:08X}-{b2:04X}-{c:04X}-{:04X}-{:012X}}}", tail >> 48, tail & 0xFFFF_FFFF_FFFF))
    }
}

/// `None` if the value is not in the known format.
pub fn actions(data: &[u8]) -> Option<Vec<Action>> {
    let mut b = Bytes(data);
    let version = b.u16()?;
    if !(1..=3).contains(&version) {
        return None;
    }
    if version == 3 {
        b.text()?; // Which account of the task applies.
    }
    let mut out = Vec::new();
    while !b.0.is_empty() {
        let kind = b.u16()?;
        b.text()?; // A name for the action.
        out.push(match kind {
            0x6666 => {
                let (program, arguments, _folder) = (b.text()?, b.text()?, b.text()?);
                if version == 3 {
                    b.u16()?;
                }
                let quoted = program.contains(' ') && !program.starts_with('"');
                let program = if quoted { format!("\"{program}\"") } else { program };
                Action::Command(format!("{program} {arguments}").trim().to_owned())
            }
            0x7777 => {
                let class = b.class()?;
                b.text()?;
                Action::Class(class)
            }
            0x8888 => {
                for _ in 0..8 {
                    b.text()?;
                }
                for _ in 0..b.u32()? {
                    b.text()?;
                }
                for _ in 0..b.u32()? {
                    b.text()?;
                    b.text()?;
                }
                Action::Message
            }
            0x9999 => {
                b.text()?;
                b.text()?;
                Action::Message
            }
            _ => return None,
        });
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> Vec<u8> {
        let units: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        [(units.len() as u32).to_le_bytes().to_vec(), units].concat()
    }

    fn start() -> Vec<u8> {
        [vec![3, 0], text("Author")].concat()
    }

    fn command(program: &str, arguments: &str) -> Vec<u8> {
        [vec![0x66, 0x66], text(""), text(program), text(arguments), text(""), vec![0, 0]].concat()
    }

    #[test]
    fn reads_commands_and_classes() {
        // {0F87369F-A4E5-4CFC-BD3E-73E6154572DD} as Windows keeps it in memory.
        let id = [0x9F, 0x36, 0x87, 0x0F, 0xE5, 0xA4, 0xFC, 0x4C, 0xBD, 0x3E, 0x73, 0xE6, 0x15, 0x45, 0x72, 0xDD];
        let class = [vec![0x77, 0x77], text("x"), id.to_vec(), text("data")].concat();
        let data = [start(), command(r"C:\Program Files\A\a.exe", "/x 1"), class, command("b.exe", "")].concat();
        assert_eq!(
            actions(&data),
            Some(vec![
                Action::Command(r#""C:\Program Files\A\a.exe" /x 1"#.into()),
                Action::Class("{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}".into()),
                Action::Command("b.exe".into()),
            ])
        );
        assert_eq!(actions(&start()), Some(vec![]));
    }

    #[test]
    fn damaged_values_are_never_read_as_empty() {
        let good = [start(), command("a.exe", "/x")].concat();
        for end in (0..good.len()).filter(|e| *e != start().len()) {
            assert_eq!(actions(&good[..end]), None, "cut at {end}");
        }
        assert_eq!(actions(&[start(), vec![0x11, 0x11, 0, 0, 0, 0]].concat()), None, "unknown kind");
        assert_eq!(actions(&[3, 0, 0xFF, 0xFF, 0xFF, 0xFF]), None, "a length beyond the end");
        assert_eq!(actions(&[9, 0]), None, "unknown version");
        let endless = [start(), vec![0x88, 0x88], [0u8; 4].repeat(9), vec![0xFF; 4]].concat();
        assert_eq!(actions(&endless), None, "a count beyond the end");
    }
}
