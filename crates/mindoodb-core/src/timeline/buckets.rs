//! Days, weeks and longer in a calendar (reference: `trendBuckets`).
use crate::query::fail;
use crate::value::{self, date, day_of, DAY};
use anyhow::Result;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

const MAX: i64 = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bucket {
    Day,
    /// From Monday on, numbered like ISO 8601 says.
    Week,
    Month,
    Quarter,
    Year,
    /// So many milliseconds, from the start of the range on.
    Ms(i64),
}
impl<'de> Deserialize<'de> for Bucket {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        Ok(match v.as_str() {
            Some("day") => Self::Day,
            Some("week") => Self::Week,
            Some("month") => Self::Month,
            Some("quarter") => Self::Quarter,
            Some("year") => Self::Year,
            None if v.is_number() => Self::Ms(v.as_f64().unwrap_or(0.0) as i64),
            _ => {
                let unknown = format!("Unknown bucket {v}: use day, week, month, quarter, year or a width in ms.");
                return Err(serde::de::Error::custom(unknown));
            }
        })
    }
}

/// Start, end and name of each bucket from `a` to `b`. The first one may start earlier, the
/// last one ends at `b`. `offset` is that of the local time to UTC, in minutes.
pub fn buckets(a: i64, b: i64, bucket: Bucket, offset: i64) -> Result<Vec<(i64, i64, String)>> {
    if b <= a {
        return fail("A trend needs a range [a, b) with a < b.");
    }
    let too_many = || fail(format!("Too many buckets (at most {MAX})."));
    if let Bucket::Ms(width) = bucket {
        if width <= 0 {
            return fail("A bucket width must be a positive number of milliseconds.");
        }
        if (b - a) / width > MAX {
            return too_many();
        }
        return Ok((0..).map(|i| a + i * width).take_while(|s| *s < b).map(|s| (s, (s + width).min(b), value::iso(s))).collect());
    }
    let shift = offset * 60_000;
    let first = (a + shift).div_euclid(DAY);
    let (y, m, _) = date(first);
    let mut day = match bucket {
        Bucket::Week => monday(first),
        Bucket::Month => day_of(y, m, 1),
        Bucket::Quarter => day_of(y, (m - 1) / 3 * 3 + 1, 1),
        Bucket::Year => day_of(y, 1, 1),
        _ => first,
    };
    let mut out = vec![];
    while day * DAY - shift < b {
        if out.len() as i64 >= MAX {
            return too_many();
        }
        let (y, m, d) = date(day);
        let in_months = |n: i64| day_of(y + (m - 1 + n) / 12, (m - 1 + n) % 12 + 1, 1);
        let (next, name) = match bucket {
            Bucket::Week => {
                let (year, week) = week(day);
                (day + 7, format!("{year}-W{week:02}"))
            }
            Bucket::Month => (in_months(1), format!("{y}-{m:02}")),
            Bucket::Quarter => (in_months(3), format!("{y}-Q{}", (m - 1) / 3 + 1)),
            Bucket::Year => (in_months(12), y.to_string()),
            _ => (day + 1, format!("{y}-{m:02}-{d:02}")),
        };
        out.push((day * DAY - shift, (next * DAY - shift).min(b), name));
        day = next;
    }
    Ok(out)
}
/// 1970 began on a Thursday.
fn monday(day: i64) -> i64 {
    day - (day + 3).rem_euclid(7)
}
/// The week belongs to the year of its Thursday.
fn week(day: i64) -> (i64, i64) {
    let thursday = monday(day) + 3;
    let (year, ..) = date(thursday);
    (year, (thursday - day_of(year, 1, 1)) / 7 + 1)
}
