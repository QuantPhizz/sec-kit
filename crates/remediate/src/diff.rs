//! Line-oriented unified diff generation.
//!
//! Deterministic LCS diff with three lines of context, producing standard
//! `--- a/...`, `+++ b/...`, `@@ -l,c +l,c @@` hunk headers.

/// A rendered unified diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiedDiff {
    pub text: String,
    pub added: usize,
    pub removed: usize,
}

impl UnifiedDiff {
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }
}

/// Produce a unified diff between two texts.
pub fn unified_diff(old: &str, new: &str, path: &str, context: usize) -> UnifiedDiff {
    if old == new {
        return UnifiedDiff {
            text: String::new(),
            added: 0,
            removed: 0,
        };
    }

    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let ops = diff_ops(&old_lines, &new_lines);

    let added = ops.iter().filter(|op| matches!(op, Op::Insert(_))).count();
    let removed = ops.iter().filter(|op| matches!(op, Op::Delete(_))).count();

    let mut text = String::new();
    text.push_str(&format!("--- a/{path}\n"));
    text.push_str(&format!("+++ b/{path}\n"));

    let mut index = 0usize;
    while index < ops.len() {
        if matches!(ops[index], Op::Equal(_)) {
            index += 1;
            continue;
        }

        let start = index.saturating_sub(context);
        let mut end = (index + context).min(ops.len());
        // Extend while another change is within 2*context of the current hunk.
        loop {
            let lookahead_end = (end + context * 2 + 1).min(ops.len());
            let next_change = ops[end..lookahead_end]
                .iter()
                .position(|op| !matches!(op, Op::Equal(_)))
                .map(|offset| end + offset);
            match next_change {
                Some(position) => end = (position + context + 1).min(ops.len()),
                None => break,
            }
        }

        let (old_start, old_count, new_start, new_count) = hunk_ranges(&ops, start, end);
        text.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            old_start + 1,
            old_count,
            new_start + 1,
            new_count
        ));
        for op in &ops[start..end] {
            match op {
                Op::Equal(line) => {
                    text.push(' ');
                    text.push_str(line);
                    text.push('\n');
                }
                Op::Delete(line) => {
                    text.push('-');
                    text.push_str(line);
                    text.push('\n');
                }
                Op::Insert(line) => {
                    text.push('+');
                    text.push_str(line);
                    text.push('\n');
                }
            }
        }
        index = end;
    }

    UnifiedDiff {
        text,
        added,
        removed,
    }
}

fn hunk_ranges(ops: &[Op<'_>], start: usize, end: usize) -> (usize, usize, usize, usize) {
    let mut old_before = 0usize;
    let mut new_before = 0usize;
    for op in &ops[..start] {
        match op {
            Op::Equal(_) => {
                old_before += 1;
                new_before += 1;
            }
            Op::Delete(_) => old_before += 1,
            Op::Insert(_) => new_before += 1,
        }
    }
    let mut old_count = 0usize;
    let mut new_count = 0usize;
    for op in &ops[start..end] {
        match op {
            Op::Equal(_) => {
                old_count += 1;
                new_count += 1;
            }
            Op::Delete(_) => old_count += 1,
            Op::Insert(_) => new_count += 1,
        }
    }
    (old_before, old_count, new_before, new_count)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

fn diff_ops<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<Op<'a>> {
    let rows = old.len() + 1;
    let cols = new.len() + 1;
    let mut table = vec![0u32; rows * cols];
    for i in (0..old.len()).rev() {
        for j in (0..new.len()).rev() {
            table[i * cols + j] = if old[i] == new[j] {
                table[(i + 1) * cols + j + 1] + 1
            } else {
                table[(i + 1) * cols + j].max(table[i * cols + j + 1])
            };
        }
    }

    let mut ops = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < old.len() && j < new.len() {
        if old[i] == new[j] {
            ops.push(Op::Equal(old[i]));
            i += 1;
            j += 1;
        } else if table[(i + 1) * cols + j] >= table[i * cols + j + 1] {
            ops.push(Op::Delete(old[i]));
            i += 1;
        } else {
            ops.push(Op::Insert(new[j]));
            j += 1;
        }
    }
    while i < old.len() {
        ops.push(Op::Delete(old[i]));
        i += 1;
    }
    while j < new.len() {
        ops.push(Op::Insert(new[j]));
        j += 1;
    }
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_input_has_no_diff() {
        let diff = unified_diff("a\nb\n", "a\nb\n", "f", 3);
        assert!(diff.is_empty());
    }

    #[test]
    fn renders_insert_and_delete() {
        let diff = unified_diff("a\nb\nc\n", "a\nB\nc\nd\n", "config", 3);
        assert!(diff.text.contains("--- a/config"));
        assert!(diff.text.contains("+++ b/config"));
        assert!(diff.text.contains("-b"));
        assert!(diff.text.contains("+B"));
        assert!(diff.text.contains("+d"));
        assert_eq!(diff.added, 2);
        assert_eq!(diff.removed, 1);
    }

    #[test]
    fn hunk_header_counts_are_consistent() {
        let diff = unified_diff("x\ny\n", "y\nz\n", "f", 1);
        let header = diff
            .text
            .lines()
            .find(|line| line.starts_with("@@"))
            .unwrap();
        assert_eq!(header, "@@ -1,2 +1,2 @@");
        let body: Vec<&str> = diff
            .text
            .lines()
            .skip_while(|line| !line.starts_with("@@"))
            .skip(1)
            .collect();
        assert_eq!(body.iter().filter(|l| l.starts_with('+')).count(), 1);
        assert_eq!(body.iter().filter(|l| l.starts_with('-')).count(), 1);
    }

    #[test]
    fn pure_append_only_inserts() {
        let diff = unified_diff("a\n", "a\nb\n", "f", 3);
        assert_eq!(diff.added, 1);
        assert_eq!(diff.removed, 0);
        assert!(!diff.text.contains("-a"));
    }
}
