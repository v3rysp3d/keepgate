use std::time::{SystemTime, UNIX_EPOCH};

/// Format a time as RFC 3339 in UTC with millisecond precision, for example
/// `2027-02-03T02:14:07.193Z`.
///
/// Hand-rolled to keep a date-time dependency out of a crate that needs
/// exactly one format. Times before the Unix epoch are clamped to it.
pub(crate) fn rfc3339_millis(time: SystemTime) -> String {
    let since_epoch = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = since_epoch.as_secs();
    let millis = since_epoch.subsec_millis();

    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (hour, minute, second) = (rem / 3600, rem % 3600 / 60, rem % 60);

    // Civil-from-days, after Howard Hinnant's `days_from_civil` paper. All
    // values are non-negative because `days` counts from 1970-01-01.
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn formats_known_instants() {
        // (seconds since the epoch, milliseconds, expected)
        let cases = [
            (0, 0, "1970-01-01T00:00:00.000Z"),
            (951_782_399, 999, "2000-02-28T23:59:59.999Z"),
            // 2000 is a leap year (divisible by 400).
            (951_782_400, 0, "2000-02-29T00:00:00.000Z"),
            (951_868_800, 0, "2000-03-01T00:00:00.000Z"),
            (1_709_164_800, 0, "2024-02-29T00:00:00.000Z"),
            (1_735_689_599, 0, "2024-12-31T23:59:59.000Z"),
            (1_735_689_600, 7, "2025-01-01T00:00:00.007Z"),
            (1_801_620_847, 193, "2027-02-03T02:14:07.193Z"),
            // 2100 is not a leap year.
            (4_107_542_400, 0, "2100-03-01T00:00:00.000Z"),
        ];
        for (secs, millis, expected) in cases {
            let time = UNIX_EPOCH + Duration::from_secs(secs) + Duration::from_millis(millis);
            assert_eq!(rfc3339_millis(time), expected);
        }
    }

    #[test]
    fn times_before_the_epoch_clamp() {
        let time = UNIX_EPOCH - Duration::from_secs(5);
        assert_eq!(rfc3339_millis(time), "1970-01-01T00:00:00.000Z");
    }
}
