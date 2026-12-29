//! What libxmlsec1 master's public headers declare beside the release's: new
//! functions and macros, and declarations master moved to another header. They
//! come from the ledger, whose items hold each declaration with the
//! preprocessor branches it stands in, and are put at the end of the header
//! master declares them in. A function or macro declared by two headers is
//! declared twice, which C allows; a type is moved instead, since a second
//! `typedef` needs C11.

use serde_json::Value;
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// The headers of one build, by file name.
pub(crate) type Headers = BTreeMap<String, String>;

/// A declaration of master's that a release header takes over.
struct Addition<'a> {
    header: &'a str,
    text: String,
    /// The preprocessor branches around it, the header's own guard left out.
    conditions: Vec<&'a str>,
}

/// Adds to the release's `headers` what the `ledger` records for master
/// alone: its version, the types it declares in another header, and the
/// functions and macros the library follows.
pub(crate) fn complete(headers: &mut Headers, ledger: &Value) -> Result<(), String> {
    let items = ledger["items"]
        .as_array()
        .ok_or("the ledger has no items")?;
    let of_kind = |kind: &'static str| {
        items
            .iter()
            .filter(move |item| item["kind"] == kind && item["only_in"] == "master")
            .filter_map(|item| Some((item, public_header(item["source"].as_str()?)?)))
    };
    for (item, header) in of_kind("macro").filter(|(_, header)| *header == "version.h") {
        if let Some(text) = headers.get_mut(header) {
            set_macro(text, field(item, "name")?, field(item, "detail")?)?;
        }
    }
    let mut additions = Vec::new();
    for (item, header) in of_kind("enum").chain(of_kind("typedef")) {
        let name = field(item, "name")?;
        let Some(origin) = release_header(items, item) else {
            return Err(format!("{name} is a type of master the release lacks"));
        };
        if origin == header {
            continue;
        }
        if let Some(text) = headers.get_mut(origin) {
            additions.push(Addition {
                header,
                text: take_type(text, name)
                    .ok_or_else(|| format!("{origin} declares no type {name}"))?,
                conditions: conditions(item, header)?,
            });
        }
    }
    for (item, header) in of_kind("macro").chain(of_kind("export-function")) {
        if header == "version.h"
            || !followed(ledger, item)
            || release_header(items, item) == Some(header)
        {
            continue;
        }
        let (name, detail) = (field(item, "name")?, field(item, "detail")?);
        // The release declares this name as a function-like macro: the
        // parentheses keep the declaration from being read as its use.
        let is_macro = item["kind"] == "export-function"
            && headers
                .values()
                .any(|text| text.contains(&format!("#define {name}(")));
        additions.push(Addition {
            header,
            text: if is_macro {
                detail.replacen(&format!("{name}("), &format!("({name})("), 1)
            } else {
                detail.to_owned()
            },
            conditions: conditions(item, header)?,
        });
    }
    // The types come first: what follows may name them.
    let types = additions.partition_point(|addition| addition.text.contains("typedef "));
    additions[..types].sort_by(by_branch);
    additions[types..].sort_by(by_branch);
    for (header, text) in headers.iter_mut() {
        let own: Vec<&Addition<'_>> = additions
            .iter()
            .filter(|addition| addition.header == header)
            .collect();
        if !own.is_empty() {
            append(text, &own).map_err(|error| format!("{header}: {error}"))?;
        }
    }
    Ok(())
}

fn field<'a>(item: &'a Value, name: &str) -> Result<&'a str, String> {
    item[name]
        .as_str()
        .ok_or_else(|| format!("a ledger item has no {name}"))
}

/// The file name of a generic public header from its place in the donor's
/// source tree, a configure template included; `None` for any other source.
fn public_header(source: &str) -> Option<&str> {
    let name = source.strip_prefix("include/xmlsec/")?;
    let name = name.strip_suffix(".in").unwrap_or(name);
    (!name.contains('/')).then_some(name)
}

/// The header the release declares the item of the same kind and name in.
fn release_header<'a>(items: &'a [Value], item: &Value) -> Option<&'a str> {
    items
        .iter()
        .find(|other| {
            other["kind"] == item["kind"]
                && other["name"] == item["name"]
                && other["only_in"] == "release"
        })
        .and_then(|other| public_header(other["source"].as_str()?))
}

fn followed(ledger: &Value, item: &Value) -> bool {
    item["divergence"]
        .as_str()
        .is_some_and(|name| ledger["divergences"][name]["followed"] == true)
}

/// The branches `item` stands in, without the include guard of `header`.
fn conditions<'a>(item: &'a Value, header: &str) -> Result<Vec<&'a str>, String> {
    let guard = format!(
        "#ifndef XMLSEC_{}",
        header.replace('.', "_").to_ascii_uppercase()
    );
    item["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|condition| {
            condition
                .as_str()
                .ok_or_else(|| "a condition is not text".to_owned())
        })
        .filter(|condition| condition.as_ref().ok() != Some(&guard.as_str()))
        .collect()
}

/// Gives the macro `name` in `text` the value it has in `definition`.
fn set_macro(text: &mut String, name: &str, definition: &str) -> Result<(), String> {
    let value = |line: &str| {
        let rest = line.strip_prefix("#define ")?.trim_start();
        let rest = rest.strip_prefix(name)?;
        rest.starts_with(char::is_whitespace)
            .then(|| rest.trim().to_owned())
    };
    let new = value(definition).ok_or_else(|| format!("{definition} gives {name} no value"))?;
    let line = text
        .lines()
        .find(|line| value(line).is_some())
        .ok_or_else(|| format!("version.h defines no {name}"))?
        .to_owned();
    let old = value(&line).ok_or("a macro without a value")?;
    let kept = &line[..line.trim_end().len() - old.len()];
    *text = text.replacen(&line, &format!("{kept}{new}"), 1);
    Ok(())
}

/// Removes the `typedef` declaring `name`, with the comment before it, from
/// `text` and returns it.
fn take_type(text: &mut String, name: &str) -> Option<String> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut index = 0;
    while index < lines.len() {
        if !lines[index].starts_with("typedef ") {
            index += 1;
            continue;
        }
        let start = index;
        let mut depth = 0_usize;
        loop {
            let line = lines.get(index)?;
            depth += line.matches('{').count();
            depth = depth.checked_sub(line.matches('}').count())?;
            index += 1;
            if depth == 0 && line.contains(';') {
                break;
            }
        }
        let declared = lines[start..index]
            .concat()
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|word| word == name);
        if !declared {
            continue;
        }
        let start = if start > 0 && lines[start - 1].trim() == "*/" {
            lines[..start]
                .iter()
                .rposition(|line| line.trim_start().starts_with("/**"))?
        } else {
            start
        };
        let taken = lines[start..index].concat();
        // The blank lines around the declaration leave one behind.
        let blank = lines[..start]
            .last()
            .is_none_or(|line| line.trim().is_empty());
        let after = lines[index..]
            .iter()
            .position(|line| !blank || !line.trim().is_empty())
            .map_or(lines.len(), |skipped| index + skipped);
        *text = [lines[..start].concat(), lines[after..].concat()].concat();
        return Some(taken.trim_end().to_owned());
    }
    None
}

/// Puts `additions` at the end of the `extern "C"` block of `text`.
fn append(text: &mut String, additions: &[&Addition<'_>]) -> Result<(), String> {
    let end = text
        .rfind("#ifdef __cplusplus\n}")
        .ok_or("no end of an extern \"C\" block")?;
    let mut block = String::from(
        "/* Declared in this header since libxmlsec1 1.4; the 1.3 declarations above\n * and in the other headers stay as they are. */\n",
    );
    let mut open: &[&str] = &[];
    for addition in additions {
        change_branch(&mut block, open, &addition.conditions);
        open = &addition.conditions;
        block.push_str(&addition.text);
        block.push('\n');
    }
    change_branch(&mut block, open, &[]);
    block.push('\n');
    text.insert_str(end, &block);
    Ok(())
}

/// The directive of a recorded condition: `if ...`, `elif ...` or `else`.
fn directive(condition: &str) -> &str {
    condition.trim_start_matches('#').trim_start()
}

/// Closes in `block` the branches of `from` that `to` is not in and opens
/// those of `to`. An `#elif` or `#else` recorded after its `#if` goes on with
/// that `#if`, so it opens and closes none of its own.
fn change_branch(block: &mut String, from: &[&str], to: &[&str]) {
    let shared = from.iter().zip(to).take_while(|(a, b)| a == b).count();
    for condition in from[shared..].iter().rev() {
        if directive(condition).starts_with("if") {
            block.push_str("#endif /* ");
            block.push_str(directive(condition));
            block.push_str(" */\n");
        }
    }
    for condition in &to[shared..] {
        block.push('#');
        block.push_str(directive(condition));
        block.push('\n');
    }
}

/// Orders branches so that each `#if` is written once: what stands outside a
/// branch before what stands in it, and an `#if` nested in a branch before
/// the `#elif` or `#else` that ends the branch.
fn by_branch(a: &Addition<'_>, b: &Addition<'_>) -> Ordering {
    let key = |condition: &&str| {
        let directive = directive(condition);
        (!directive.starts_with("if"), directive.to_owned())
    };
    a.conditions
        .iter()
        .map(key)
        .cmp(b.conditions.iter().map(key))
}
