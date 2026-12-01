//! Deterministic JSON encoding for hash-chained rows.
//!
//! Object keys are sorted at every depth so a hash is independent of map
//! implementation and of how Postgres returns `jsonb`. `serde_json` happens to
//! sort keys because its map is a `BTreeMap`, but that is a feature-flag
//! property: enabling `preserve_order` anywhere in the dependency graph would
//! make serialisation follow insertion order. Canonicalising here removes that
//! dependency.

pub(crate) fn canonical_json(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &serde_json::Value, out: &mut String) {
    use serde_json::Value;

    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|left, right| left.0.cmp(right.0));

            out.push('{');

            for (index, (key, value)) in entries.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }

                out.push_str(&serde_json::to_string(key).unwrap_or_default());
                out.push(':');
                write_canonical(value, out);
            }

            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');

            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }

                write_canonical(item, out);
            }

            out.push(']');
        }
        scalar => out.push_str(&serde_json::to_string(scalar).unwrap_or_default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_sorted_at_every_depth() {
        let nested: serde_json::Value =
            serde_json::from_str(r#"{"b":1,"a":{"z":2,"y":[{"d":4,"c":3}]}}"#).expect("json");

        assert_eq!(
            canonical_json(&nested),
            r#"{"a":{"y":[{"c":3,"d":4}],"z":2},"b":1}"#
        );
    }
}
