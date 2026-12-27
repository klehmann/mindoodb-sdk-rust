//! Splits text into words to look for.
use unicode_segmentation::UnicodeSegmentation;

/// Whether the script writes words without spaces between them.
fn runs_on(c: char) -> bool {
    matches!(c as u32,
        // Thai and Lao, Myanmar, Khmer, and others of the region
        0x0E00..=0x0EFF | 0x1000..=0x109F | 0x1780..=0x17FF | 0x1950..=0x19DF | 0x1A20..=0x1AAF | 0xA9E0..=0xA9FF | 0xAA60..=0xAADF
        // Japanese and Chinese
        | 0x3005..=0x3007 | 0x3040..=0x30FF | 0x31F0..=0x31FF | 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF | 0xFF66..=0xFF9F
        | 0x20000..=0x3FFFF)
}
/// Words in lower case. Of scripts without spaces nobody knows here where a word ends:
/// their signs are words of their own, and those that follow each other are one phrase.
pub fn phrases(text: &str) -> Vec<Vec<String>> {
    let (mut out, mut end): (Vec<Vec<String>>, _) = (vec![], None);
    for (at, word) in text.unicode_word_indices() {
        // The index splits at every other character that is no letter.
        let term = word.to_lowercase().replace('\'', "’");
        let goes_on = word.chars().all(runs_on);
        match out.last_mut() {
            Some(last) if goes_on && end == Some(at) => last.push(term),
            _ => out.push(vec![term]),
        }
        end = goes_on.then_some(at + word.len());
    }
    out
}
/// How many characters have to be changed, added or left out. None if more than `max`.
pub fn distance(a: &[char], b: &[char], max: usize) -> Option<usize> {
    if a.len().abs_diff(b.len()) > max {
        return None;
    }
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.iter().enumerate() {
        let mut above_left = std::mem::replace(&mut row[0], i + 1);
        for (j, y) in b.iter().enumerate() {
            let new = (above_left + usize::from(x != y)).min(row[j] + 1).min(row[j + 1] + 1);
            above_left = std::mem::replace(&mut row[j + 1], new);
        }
        if row.iter().all(|n| *n > max) {
            return None;
        }
    }
    row.last().copied().filter(|n| *n <= max)
}
