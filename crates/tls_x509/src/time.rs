// The times of certificates (RFC 5280, 4.1.2.5) and seconds since 1970, by the
// proleptic Gregorian calendar, as civil dates are counted.

use crate::der;
use crate::error::Error;

/// The first year that UTCTime can't hold, so that GeneralizedTime is used from it on.
pub const FIRST_GENERALIZED_YEAR: u64 = 2050;

const SECONDS_PER_DAY: u64 = 86_400;

fn is_leap(year: u64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// The days from 1970-01-01 to the first day of `year`, for a year from 1970 to 9999.
fn days_before_year(year: u64) -> u64 {
    // Leap years from year 1 up to the year before, less those up to 1969.
    let before = year.saturating_sub(1);
    let leaps = before / 4 - before / 100 + before / 400;
    let leaps_before_1970 = 1969 / 4 - 1969 / 100 + 1969 / 400;
    let years = year.saturating_sub(1970);
    years
        .saturating_mul(365)
        .saturating_add(leaps.saturating_sub(leaps_before_1970))
}

/// The days of the months of `year` before `month`.
fn days_before_month(year: u64, month: u64) -> u64 {
    let mut days = 0u64;
    for m in 1..13u64 {
        if m < month {
            days = days.saturating_add(days_in_month(year, m));
        }
    }
    days
}

/// Seconds since 1970 of a civil time, which the caller checked. Times before 1970 are 0.
pub fn seconds(year: u64, month: u64, day: u64, hour: u64, minute: u64, second: u64) -> u64 {
    if year < 1970 {
        return 0;
    }
    let days = days_before_year(year)
        .saturating_add(days_before_month(year, month))
        .saturating_add(day.saturating_sub(1));
    days.saturating_mul(SECONDS_PER_DAY)
        .saturating_add(hour.saturating_mul(3600))
        .saturating_add(minute.saturating_mul(60))
        .saturating_add(second)
}

/// The civil time of seconds since 1970: year, month, day, hour, minute, second. Years
/// after 9999 give 9999-12-31 23:59:59, which RFC 5280, 4.1.2.5, takes for no end.
pub fn civil(time: u64) -> (u64, u64, u64, u64, u64, u64) {
    let mut days = time / SECONDS_PER_DAY;
    let rest = time % SECONDS_PER_DAY;
    let mut year = 1970u64;
    // Whole runs of 400 years have the same number of days.
    let era = 146_097u64;
    year = year.saturating_add((days / era).saturating_mul(400));
    days %= era;
    if year > 9999 {
        return (9999, 12, 31, 23, 59, 59);
    }
    for _ in 0..400 {
        let length = if is_leap(year) { 366 } else { 365 };
        if days >= length {
            days -= length;
            year = year.saturating_add(1);
        }
    }
    if year > 9999 {
        return (9999, 12, 31, 23, 59, 59);
    }
    let mut month = 1u64;
    for m in 1..13u64 {
        let length = days_in_month(year, m);
        if month == m && days >= length {
            days -= length;
            month += 1;
        }
    }
    (
        year,
        month,
        days.saturating_add(1),
        rest / 3600,
        rest % 3600 / 60,
        rest % 60,
    )
}

/// The number of `count` decimal digits at `at`.
fn digits(text: &[u8], at: usize, count: usize) -> Result<u64, Error> {
    let mut number = 0u64;
    for i in 0..count {
        let c = match text.get(at.saturating_add(i)) {
            Some(c) => *c,
            None => return Err(Error::Malformed),
        };
        if !c.is_ascii_digit() {
            return Err(Error::Malformed);
        }
        number = number
            .saturating_mul(10)
            .saturating_add(c.wrapping_sub(b'0') as u64);
    }
    Ok(number)
}

/// A UTCTime "YYMMDDHHMMSSZ" or a GeneralizedTime "YYYYMMDDHHMMSSZ", in seconds since
/// 1970. RFC 5280 allows no other forms.
pub fn read(tag: u8, text: &[u8]) -> Result<u64, Error> {
    let (year, at) = if tag == der::UTC_TIME {
        if text.len() != 13 {
            return Err(Error::Malformed);
        }
        let short = digits(text, 0, 2)?;
        // RFC 5280, 4.1.2.5.1: 50 to 99 are 19xx.
        (
            if short >= 50 {
                short.saturating_add(1900)
            } else {
                2000 + short
            },
            2,
        )
    } else if tag == der::GENERALIZED_TIME {
        if text.len() != 15 {
            return Err(Error::Malformed);
        }
        (digits(text, 0, 4)?, 4)
    } else {
        return Err(Error::Malformed);
    };
    let month = digits(text, at, 2)?;
    let day = digits(text, at + 2, 2)?;
    let hour = digits(text, at + 4, 2)?;
    let minute = digits(text, at + 6, 2)?;
    let second = digits(text, at + 8, 2)?;
    if text.get(at + 10) != Some(&b'Z') {
        return Err(Error::Malformed);
    }
    if month < 1 || month > 12 || day < 1 || day > days_in_month(year, month) {
        return Err(Error::Malformed);
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err(Error::Malformed);
    }
    Ok(seconds(year, month, day, hour, minute, second))
}

/// Writes a time as RFC 5280 asks: UTCTime before 2050, GeneralizedTime from then on.
pub fn write(writer: &mut der::Writer, time: u64) {
    let (year, month, day, hour, minute, second) = civil(time);
    let mut text = Vec::new();
    let tag = if year < FIRST_GENERALIZED_YEAR {
        push_two(&mut text, year % 100);
        der::UTC_TIME
    } else {
        push_two(&mut text, year / 100);
        push_two(&mut text, year % 100);
        der::GENERALIZED_TIME
    };
    push_two(&mut text, month);
    push_two(&mut text, day);
    push_two(&mut text, hour);
    push_two(&mut text, minute);
    push_two(&mut text, second);
    text.push(b'Z');
    writer.element(tag, &text);
}

fn push_two(text: &mut Vec<u8>, number: u64) {
    text.push(b'0'.wrapping_add((number / 10 % 10) as u8));
    text.push(b'0'.wrapping_add((number % 10) as u8));
}
