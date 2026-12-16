//! Amiga `.fd` files: the offsets and register arguments of a library's functions, read at run
//! time from files the user supplies (docs/internals/LIBDATA.md, "Amiga .fd files"). Nothing of
//! them is embedded.

/// A register of the 68000 integer unit, numbered as the decoder does: `0..8` are `d0`-`d7` and
/// `8..15` are `a0`-`a6`.
pub type Reg = u8;

/// One library function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Func {
    pub name: String,
    /// The library vector offset: the function is called as `jsr -lvo(base)`; a multiple of 6.
    pub lvo: u32,
    /// Argument names and the registers that carry them, in declaration order; when the entry lists
    /// more registers than arguments (a `double` takes two), one parameter per register, named by it.
    pub params: Vec<(String, Reg)>,
    /// Listed between `##private` and `##public`.
    pub private: bool,
}

/// The functions of one `.fd` file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FdFile {
    /// The `##base` name (`_DOSBase`), empty when the file has none.
    pub base: String,
    pub funcs: Vec<Func>,
    /// Lines that could not be read, as `line N: reason`. The function a bad line declares is
    /// absent, and the offsets after it are unaffected.
    pub warnings: Vec<String>,
}

impl FdFile {
    /// The function at library offset `lvo` (positive: `jsr -lvo(a6)`).
    pub fn at(&self, lvo: u32) -> Option<&Func> {
        self.funcs.iter().find(|f| f.lvo == lvo)
    }

    pub fn by_name(&self, name: &str) -> Option<&Func> {
        self.funcs.iter().find(|f| f.name == name)
    }
}

/// The offset of the first function when the file has no `##bias`: a library's open, close,
/// expunge and reserved vectors take the six bytes before it each.
const FIRST_BIAS: u32 = 30;

/// Reads the text of a `.fd` file.
///
/// `*` starts a comment line. `##base`, `##bias`, `##public` and `##private` are read, `##end`
/// and every other directive (`==version`, `==include`) are ignored. An entry is
/// `Name(arg,arg)(reg,reg)`: registers separated by `/` or `,`, in any case, `a0-a1` meaning
/// `a0,a1`; more registers than arguments is a value in several (a `double`), listed by register.
/// Each entry, private ones and malformed ones included, takes one vector of six bytes.
pub fn parse(text: &str) -> FdFile {
    let mut file = FdFile::default();
    let (mut bias, mut private) = (FIRST_BIAS, false);
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('*') || line.starts_with("==") {
            continue;
        }
        let at = index + 1;
        if let Some(directive) = line.strip_prefix("##") {
            let mut words = directive.split_whitespace();
            match (words.next().map(str::to_ascii_lowercase).as_deref(), words.next()) {
                (Some("base"), Some(name)) => file.base = name.to_string(),
                (Some("bias"), Some(value)) => match value.parse() {
                    Ok(value) => bias = value,
                    Err(_) => file.warnings.push(format!("line {at}: bad bias `{value}`")),
                },
                (Some("public"), _) => private = false,
                (Some("private"), _) => private = true,
                _ => {}
            }
            continue;
        }
        match entry(line) {
            Ok((name, params)) => {
                file.funcs.push(Func { name, lvo: bias, params, private });
                bias += 6;
            }
            Err(reason) => {
                file.warnings.push(format!("line {at}: {reason}"));
                // A line shaped like an entry holds its vector even when it cannot be read.
                if line.contains('(') {
                    bias += 6;
                }
            }
        }
    }
    file
}

/// `Name(arg,arg)(reg/reg)`: the name and the arguments with their registers.
fn entry(line: &str) -> Result<(String, Vec<(String, Reg)>), String> {
    let open = line.find('(').ok_or("not a function entry")?;
    let name = line[..open].trim();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(format!("bad function name `{name}`"));
    }
    let rest = &line[open + 1..];
    let close = rest.find(')').ok_or("unterminated argument list")?;
    let args = &rest[..close];
    let regs = rest[close + 1..].trim().strip_prefix('(').ok_or("no register list")?;
    let regs = regs.split(')').next().unwrap_or("");
    let args: Vec<&str> = args.split(',').map(str::trim).filter(|a| !a.is_empty()).collect();
    let mut list = Vec::new();
    for item in regs.split(['/', ',']).map(str::trim).filter(|r| !r.is_empty()) {
        match item.split_once('-') {
            Some((from, to)) => {
                let (from, to) = (register(from)?, register(to)?);
                if from > to || (from < 8) != (to < 8) {
                    return Err(format!("bad register range `{item}`"));
                }
                list.extend(from..=to);
            }
            None => list.push(register(item)?),
        }
    }
    if args.len() > list.len() {
        return Err(format!("`{name}` has {} arguments and {} registers", args.len(), list.len()));
    }
    // More registers than arguments: a value wider than a register (a `double`, in two) is listed
    // under one name (`Log(parm)(d0/d1)`), and a file does not say which. Each register is then a
    // parameter of its own, named by the register.
    if args.len() < list.len() {
        return Ok((name.to_string(), list.into_iter().map(|r| (register_name(r), r)).collect()));
    }
    Ok((name.to_string(), args.iter().map(|a| a.to_string()).zip(list).collect()))
}

/// The name of a register, as `register` reads it.
fn register_name(reg: Reg) -> String {
    if reg < 8 { format!("d{reg}") } else { format!("a{}", reg - 8) }
}

/// `d0`-`d7` and `a0`-`a6`, in any case; `a7` is the stack pointer, which carries no argument.
fn register(text: &str) -> Result<Reg, String> {
    let bytes = text.as_bytes();
    match bytes {
        [kind, digit @ b'0'..=b'7'] => {
            let n = digit - b'0';
            match kind.to_ascii_lowercase() {
                b'd' => Ok(n),
                b'a' if n < 7 => Ok(8 + n),
                _ => Err(format!("bad register `{text}`")),
            }
        }
        _ => Err(format!("bad register `{text}`")),
    }
}
