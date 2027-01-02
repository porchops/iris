//! The text `CreateProcessW` takes: which program may be run, the one command line string and the environment block. Nothing here
//! starts anything.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows_sys::Win32::Globalization::{CSTR_EQUAL, CSTR_LESS_THAN, CompareStringOrdinal};

fn refused(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why)
}

/// The UTF-16 of `text`, refused when it holds a NUL: Windows would end the string there and use what is left.
pub(crate) fn units(text: &OsStr) -> io::Result<Vec<u16>> {
    let units: Vec<u16> = text.encode_wide().collect();
    if units.contains(&0) {
        return Err(refused("a NUL in a program, argument, directory or environment entry"));
    }
    Ok(units)
}

/// The program is handed to `CreateProcessW` as the application name, so it is run from where it says and nowhere else: no `PATH`
/// or current directory lookup. A script is refused because Windows runs it through `cmd.exe`, which splits its arguments by
/// other rules than [`quote`] writes. Only a name that ends in `.exe` is taken, since Windows also runs `x.bat.` and `x.bat ` as
/// the script.
fn check_program(program: &OsStr) -> io::Result<()> {
    units(program)?;
    if !Path::new(program).is_absolute() {
        return Err(refused("the program must be an absolute path"));
    }
    let name = program.to_string_lossy().to_ascii_lowercase();
    if name.ends_with(".bat") || name.ends_with(".cmd") {
        return Err(refused("a .bat or .cmd program is refused: cmd.exe would parse its arguments"));
    }
    if !name.ends_with(".exe") {
        return Err(refused("the program must be an .exe"));
    }
    Ok(())
}

/// Append one argument so that `CommandLineToArgvW` gives it back: quoted when it is empty or holds white space or a quote, a
/// quote escaped by a backslash, and the backslashes before a quote (the closing one too) doubled.
fn quote(line: &mut Vec<u16>, arg: &[u16]) {
    let (slash, mark) = (u16::from(b'\\'), u16::from(b'"'));
    let wrap = arg.is_empty() || arg.iter().any(|u| matches!(*u, 0x20 | 0x09..=0x0D | 0x22));
    if !wrap {
        line.extend_from_slice(arg);
        return;
    }
    line.push(mark);
    let mut slashes = 0;
    for &u in arg {
        if u == mark {
            // each backslash before the quote doubled, and one more to escape it
            line.extend(std::iter::repeat_n(slash, slashes + 1));
        }
        slashes = if u == slash { slashes + 1 } else { 0 };
        line.push(u);
    }
    line.extend(std::iter::repeat_n(slash, slashes));
    line.push(mark);
}

/// The command line, the program first, ending in a NUL.
pub(crate) fn command_line(program: &OsStr, args: &[OsString]) -> io::Result<Vec<u16>> {
    check_program(program)?;
    // the program's name is split by another rule (no backslash escapes), and a path holds no quote
    let program = units(program)?;
    if program.contains(&u16::from(b'"')) {
        return Err(refused("a quote in the program's path"));
    }
    let mut line = vec![u16::from(b'"')];
    line.extend(program);
    line.push(u16::from(b'"'));
    for arg in args {
        line.push(u16::from(b' '));
        quote(&mut line, &units(arg)?);
    }
    line.push(0);
    Ok(line)
}

/// A variable's name, ordered and compared as Windows does: by code unit, ignoring case.
#[derive(Debug)]
struct Name(Vec<u16>);

impl Ord for Name {
    fn cmp(&self, other: &Name) -> Ordering {
        let len = |name: &[u16]| i32::try_from(name.len()).unwrap_or(i32::MAX);
        // SAFETY: two slices with their own lengths.
        match unsafe { CompareStringOrdinal(self.0.as_ptr(), len(&self.0), other.0.as_ptr(), len(&other.0), 1) } {
            CSTR_LESS_THAN => Ordering::Less,
            CSTR_EQUAL => Ordering::Equal,
            _ => Ordering::Greater,
        }
    }
}

impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Name) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Name) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Name {}

/// The environment block of a child, `None` for "the same as this process's". `changes` are applied in order over `inherited`, or
/// over nothing when `clear` is set: names that differ only in case are one variable, the last change wins and gives it its
/// spelling, and `None` removes it. The block is sorted by name, as Windows expects.
pub(crate) fn environment(clear: bool, inherited: impl Iterator<Item = (OsString, OsString)>, changes: &[(OsString, Option<OsString>)]) -> io::Result<Option<Vec<u16>>> {
    if !clear && changes.is_empty() {
        return Ok(None);
    }
    let mut vars = BTreeMap::new();
    if !clear {
        for (name, value) in inherited {
            let (name, value) = (units(&name)?, units(&value)?);
            vars.insert(Name(name.clone()), (name, value));
        }
    }
    for (name, value) in changes {
        let name = units(name)?;
        if name.is_empty() || name.contains(&u16::from(b'=')) {
            return Err(refused("an environment name that is empty or holds `=`"));
        }
        let key = Name(name.clone());
        // removed first: an insert over an equal key would keep the old key
        vars.remove(&key);
        if let Some(value) = value {
            vars.insert(key, (name, units(value)?));
        }
    }
    let mut block = Vec::new();
    for (name, value) in vars.values() {
        block.extend_from_slice(name);
        block.push(u16::from(b'='));
        block.extend_from_slice(value);
        block.push(0);
    }
    // two NULs end a block, an empty one too
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(Some(block))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(args: &[&str]) -> String {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let mut units = command_line(OsStr::new(r"C:\a b\p.exe"), &args).expect("a command line");
        assert_eq!(units.pop(), Some(0));
        String::from_utf16(&units).expect("UTF-16")
    }

    #[test]
    fn arguments_are_quoted_by_the_rules_windows_splits_with() {
        assert_eq!(line(&["a", "b c", "", r#"d"e"#, r"f\", r"g h\", r#"i\"j"#, "é"]), r#""C:\a b\p.exe" a "b c" "" "d\"e" f\ "g h\\" "i\\\"j" é"#);
    }

    #[test]
    fn half_a_surrogate_pair_is_passed_on_as_it_is() {
        let arg: OsString = std::os::windows::ffi::OsStringExt::from_wide(&[0x61, 0xD800, 0x20]);
        let units = command_line(OsStr::new(r"C:\p.exe"), &[arg]).expect("a command line");
        assert!(units.ends_with(&[0x20, 0x22, 0x61, 0xD800, 0x20, 0x22, 0]), "{units:?}");
    }

    #[test]
    fn the_environment_block_is_sorted_and_names_ignore_case() {
        let block = |clear, changes: &[(&str, Option<&str>)]| {
            let inherited = [("b", "2"), ("Path", "old"), ("=C:", r"C:\x")].map(|(k, v)| (k.into(), v.into()));
            let changes: Vec<(OsString, Option<OsString>)> = changes.iter().map(|(k, v)| (OsString::from(k), v.map(OsString::from))).collect();
            environment(clear, inherited.into_iter(), &changes).map(|b| b.map(|b| String::from_utf16(&b).expect("UTF-16")))
        };
        assert_eq!(block(false, &[]).unwrap(), None, "inherited as it is");
        assert_eq!(block(false, &[("PATH", Some("new")), ("A", Some("1")), ("a", Some("3")), ("B", None)]).unwrap().as_deref(), Some("=C:=C:\\x\0a=3\0PATH=new\0\0"));
        assert_eq!(block(true, &[("z", Some("1")), ("Y", Some(""))]).unwrap().as_deref(), Some("Y=\0z=1\0\0"));
        assert_eq!(block(true, &[]).unwrap().as_deref(), Some("\0\0"));
        for bad in [("", "v"), ("a=b", "v"), ("=a", "v"), ("a\0", "v"), ("a", "v\0w")] {
            assert_eq!(block(true, &[(bad.0, Some(bad.1))]).expect_err("refused").kind(), io::ErrorKind::InvalidInput, "{bad:?}");
        }
    }
}
