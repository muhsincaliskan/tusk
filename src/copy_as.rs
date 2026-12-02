//! "Copy Row As ▸ …" / export formats: TSV, CSV, JSON, SQL
//! INSERT, SQL UPDATE, Markdown. Pure functions over row values (JSON values
//! as fetched with `row_to_json`), shared by the grid menus and Export.

use serde_json::Value;

use crate::db::{GridColumnMeta, quote_ident};
use crate::engine::Dialect;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyFormat {
    Tsv,
    Csv,
    Json,
    Insert,
    Update,
    Markdown,
}

impl CopyFormat {
    pub const ALL: [CopyFormat; 6] = [
        CopyFormat::Tsv,
        CopyFormat::Csv,
        CopyFormat::Json,
        CopyFormat::Insert,
        CopyFormat::Update,
        CopyFormat::Markdown,
    ];

    pub fn label(self) -> &'static str {
        match self {
            CopyFormat::Tsv => "TSV",
            CopyFormat::Csv => "CSV",
            CopyFormat::Json => "JSON",
            CopyFormat::Insert => "SQL INSERT",
            CopyFormat::Update => "SQL UPDATE",
            CopyFormat::Markdown => "Markdown",
        }
    }
}

/// Where the rows came from (for INSERT / UPDATE).
pub struct Target<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    /// Column indexes of the primary key (UPDATE's WHERE). Empty = match
    /// on every column (`IS NOT DISTINCT FROM`).
    pub key: &'a [usize],
    /// How each column's values are written (by column index). Missing =
    /// [`Literal::Plain`].
    pub literals: &'a [Literal],
}

impl Target<'_> {
    /// SQL literal of column `i`'s value.
    pub fn literal(&self, i: usize, v: &Value) -> String {
        self.literals.get(i).copied().unwrap_or_default().render(v)
    }
}

/// How a column's values are written as SQL literals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Literal {
    #[default]
    Plain,
    /// Oracle DATE / TIMESTAMP [WITH [LOCAL] TIME ZONE]: a quoted string only
    /// converts under the session's NLS formats, so write `TIMESTAMP '…'`.
    OracleTimestamp,
}

impl Literal {
    pub fn for_column(dialect: Dialect, column: &GridColumnMeta) -> Self {
        match (dialect, column.pg_type.as_str()) {
            (Dialect::Oracle, "timestamp" | "timestamptz") => Literal::OracleTimestamp,
            _ => Literal::Plain,
        }
    }

    pub fn for_columns(dialect: Dialect, columns: &[GridColumnMeta]) -> Vec<Self> {
        columns
            .iter()
            .map(|c| Literal::for_column(dialect, c))
            .collect()
    }

    pub fn render(self, v: &Value) -> String {
        match (self, v) {
            (Literal::OracleTimestamp, Value::String(s)) if is_date_time(s) => {
                format!("TIMESTAMP '{}'", spaced_offset(s))
            }
            _ => sql_literal(v),
        }
    }
}

const DATE_TIME_SHAPE: &[u8; 19] = b"0000-00-00 00:00:00";

/// `YYYY-MM-DD HH:MI:SS…`, as the drivers read dates back.
fn is_date_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= DATE_TIME_SHAPE.len()
        && DATE_TIME_SHAPE.iter().zip(b).all(|(shape, c)| match shape {
            b'0' => c.is_ascii_digit(),
            sep => sep == c,
        })
        && b[DATE_TIME_SHAPE.len()..]
            .iter()
            .all(|c| c.is_ascii_digit() || b".+-: ".contains(c))
}

/// Oracle's TIMESTAMP literal wants a space before the zone offset:
/// `2026-01-01 10:00:00+03:00` → `2026-01-01 10:00:00 +03:00`.
fn spaced_offset(s: &str) -> String {
    let time_start = "0000-00-00 ".len();
    match s[time_start..].find(['+', '-']) {
        Some(at) if !s[..time_start + at].ends_with(' ') => {
            let (date_time, offset) = s.split_at(time_start + at);
            format!("{date_time} {offset}")
        }
        _ => s.to_string(),
    }
}

/// Display text of a value (NULL → empty; JSON objects compact).
pub fn plain(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// SQL literal of column `i`'s value, typed by the target when there is one.
pub fn column_literal(target: Option<&Target>, i: usize, v: &Value) -> String {
    target.map_or_else(|| sql_literal(v), |t| t.literal(i, v))
}

/// SQL literal of a value.
pub fn sql_literal(v: &Value) -> String {
    match v {
        Value::Null => "NULL".into(),
        Value::Bool(b) => if *b { "TRUE" } else { "FALSE" }.into(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => format!("'{}'", s.replace('\'', "''")),
        other => format!("'{}'", other.to_string().replace('\'', "''")),
    }
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn md_field(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// Rows in `fmt`. `header` adds the column-name line (TSV / CSV).
pub fn format_rows(
    fmt: CopyFormat,
    columns: &[String],
    rows: &[Vec<Value>],
    target: Option<&Target>,
    header: bool,
) -> String {
    let get = |row: &Vec<Value>, i: usize| row.get(i).cloned().unwrap_or(Value::Null);
    match fmt {
        CopyFormat::Tsv | CopyFormat::Csv => {
            let (sep, field): (&str, fn(&str) -> String) = if fmt == CopyFormat::Tsv {
                ("\t", |s| s.replace(['\t', '\n'], " "))
            } else {
                (",", csv_field)
            };
            let mut out: Vec<String> = Vec::new();
            if header {
                out.push(
                    columns
                        .iter()
                        .map(|c| field(c))
                        .collect::<Vec<_>>()
                        .join(sep),
                );
            }
            for row in rows {
                out.push(
                    (0..columns.len())
                        .map(|i| field(&plain(&get(row, i))))
                        .collect::<Vec<_>>()
                        .join(sep),
                );
            }
            out.join("\n")
        }
        CopyFormat::Json => {
            let objs: Vec<Value> = rows
                .iter()
                .map(|row| {
                    Value::Object(
                        columns
                            .iter()
                            .enumerate()
                            .map(|(i, c)| (c.clone(), get(row, i)))
                            .collect(),
                    )
                })
                .collect();
            let v = if objs.len() == 1 {
                objs.into_iter().next().unwrap_or(Value::Null)
            } else {
                Value::Array(objs)
            };
            serde_json::to_string_pretty(&v).unwrap_or_default()
        }
        CopyFormat::Insert => {
            let table = target
                .map(|t| format!("{}.{}", quote_ident(t.schema), quote_ident(t.table)))
                .unwrap_or_else(|| "\"table\"".into());
            let cols = columns
                .iter()
                .map(|c| quote_ident(c))
                .collect::<Vec<_>>()
                .join(", ");
            rows.iter()
                .map(|row| {
                    let vals = (0..columns.len())
                        .map(|i| column_literal(target, i, &get(row, i)))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("INSERT INTO {table} ({cols}) VALUES ({vals});")
                })
                .collect::<Vec<_>>()
                .join("\n")
        }
        CopyFormat::Update => {
            let Some(t) = target else {
                return String::new();
            };
            let table = format!("{}.{}", quote_ident(t.schema), quote_ident(t.table));
            rows.iter()
                .map(|row| {
                    let key: Vec<usize> = if t.key.is_empty() {
                        (0..columns.len()).collect()
                    } else {
                        t.key.to_vec()
                    };
                    let set = (0..columns.len())
                        .filter(|i| !t.key.contains(i))
                        .map(|i| {
                            format!(
                                "{} = {}",
                                quote_ident(&columns[i]),
                                t.literal(i, &get(row, i))
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    let wh = key
                        .iter()
                        .map(|&i| {
                            let v = get(row, i);
                            if t.key.is_empty() {
                                format!(
                                    "{} IS NOT DISTINCT FROM {}",
                                    quote_ident(&columns[i]),
                                    t.literal(i, &v)
                                )
                            } else {
                                format!("{} = {}", quote_ident(&columns[i]), t.literal(i, &v))
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" AND ");
                    format!("UPDATE {table} SET {set} WHERE {wh};")
                })
                .collect::<Vec<_>>()
                .join("\n")
        }
        CopyFormat::Markdown => {
            let mut out = vec![
                format!(
                    "| {} |",
                    columns
                        .iter()
                        .map(|c| md_field(c))
                        .collect::<Vec<_>>()
                        .join(" | ")
                ),
                format!(
                    "|{}|",
                    columns
                        .iter()
                        .map(|_| " --- ")
                        .collect::<Vec<_>>()
                        .join("|")
                ),
            ];
            for row in rows {
                out.push(format!(
                    "| {} |",
                    (0..columns.len())
                        .map(|i| md_field(&plain(&get(row, i))))
                        .collect::<Vec<_>>()
                        .join(" | ")
                ));
            }
            out.join("\n")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CopyFormat, Literal, Target, format_rows, sql_literal};
    use crate::db::GridColumnMeta;
    use crate::engine::Dialect;
    use serde_json::json;

    fn column(pg_type: &str) -> GridColumnMeta {
        GridColumnMeta {
            name: "c".into(),
            pg_type: pg_type.into(),
            sql_type: pg_type.into(),
            nullable: true,
            default: None,
            comment: None,
            is_pk: false,
            foreign_key: None,
            enum_values: Vec::new(),
        }
    }

    fn data() -> (Vec<String>, Vec<Vec<serde_json::Value>>) {
        (
            vec!["id".into(), "name".into(), "note".into()],
            vec![vec![json!(1), json!("O'Neil, Jr"), json!(null)]],
        )
    }

    #[test]
    fn every_format() {
        let (cols, rows) = data();
        let t = Target {
            schema: "public",
            table: "people",
            key: &[0],
            literals: &[],
        };
        assert_eq!(
            format_rows(CopyFormat::Tsv, &cols, &rows, None, true),
            "id\tname\tnote\n1\tO'Neil, Jr\t"
        );
        assert_eq!(
            format_rows(CopyFormat::Csv, &cols, &rows, None, false),
            "1,\"O'Neil, Jr\","
        );
        assert_eq!(
            format_rows(CopyFormat::Insert, &cols, &rows, Some(&t), false),
            "INSERT INTO \"public\".\"people\" (\"id\", \"name\", \"note\") VALUES (1, 'O''Neil, Jr', NULL);"
        );
        assert_eq!(
            format_rows(CopyFormat::Update, &cols, &rows, Some(&t), false),
            "UPDATE \"public\".\"people\" SET \"name\" = 'O''Neil, Jr', \"note\" = NULL WHERE \"id\" = 1;"
        );
        assert!(
            format_rows(CopyFormat::Json, &cols, &rows, None, false)
                .contains("\"name\": \"O'Neil, Jr\"")
        );
        assert_eq!(
            format_rows(CopyFormat::Markdown, &cols, &rows, None, false),
            "| id | name | note |\n| --- | --- | --- |\n| 1 | O'Neil, Jr |  |"
        );
        assert_eq!(sql_literal(&json!(true)), "TRUE");
    }

    #[test]
    fn oracle_date_columns_use_timestamp_literals() {
        let cols = [column("int8"), column("timestamp"), column("timestamptz")];
        assert_eq!(
            Literal::for_columns(Dialect::Oracle, &cols),
            [
                Literal::Plain,
                Literal::OracleTimestamp,
                Literal::OracleTimestamp
            ]
        );
        assert_eq!(
            Literal::for_columns(Dialect::Postgres, &cols),
            [Literal::Plain; 3]
        );
    }

    #[test]
    fn oracle_timestamp_literal() {
        let ts = Literal::OracleTimestamp;
        assert_eq!(
            ts.render(&json!("2026-01-01 10:00:00")),
            "TIMESTAMP '2026-01-01 10:00:00'"
        );
        assert_eq!(
            ts.render(&json!("2026-01-01 10:00:00.123456")),
            "TIMESTAMP '2026-01-01 10:00:00.123456'"
        );
        assert_eq!(
            ts.render(&json!("2026-01-01 10:00:00.5+03:00")),
            "TIMESTAMP '2026-01-01 10:00:00.5 +03:00'"
        );
        assert_eq!(
            ts.render(&json!("2026-01-01 10:00:00-05:30")),
            "TIMESTAMP '2026-01-01 10:00:00 -05:30'"
        );
        assert_eq!(
            ts.render(&json!("2026-01-01 10:00:00 +03:00")),
            "TIMESTAMP '2026-01-01 10:00:00 +03:00'"
        );
        assert_eq!(ts.render(&json!(null)), "NULL");
        assert_eq!(ts.render(&json!("not a date")), "'not a date'");
        assert_eq!(
            ts.render(&json!("2026-01-01 10:00:00'x")),
            "'2026-01-01 10:00:00''x'"
        );
    }

    #[test]
    fn oracle_insert_and_update_use_timestamp_literals() {
        let cols = vec!["id".to_string(), "born".to_string()];
        let rows = vec![vec![json!(1), json!("1990-01-02 00:00:00")]];
        let t = Target {
            schema: "HR",
            table: "PEOPLE",
            key: &[0],
            literals: &[Literal::Plain, Literal::OracleTimestamp],
        };
        assert_eq!(
            format_rows(CopyFormat::Insert, &cols, &rows, Some(&t), false),
            "INSERT INTO \"HR\".\"PEOPLE\" (\"id\", \"born\") VALUES (1, TIMESTAMP '1990-01-02 00:00:00');"
        );
        assert_eq!(
            format_rows(CopyFormat::Update, &cols, &rows, Some(&t), false),
            "UPDATE \"HR\".\"PEOPLE\" SET \"born\" = TIMESTAMP '1990-01-02 00:00:00' WHERE \"id\" = 1;"
        );
    }
}
