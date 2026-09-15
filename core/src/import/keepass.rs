//! KeePass 2.x / KeePassXC XML export (`File → Export → KeePass XML`).
//! Entries in the recycle bin and `<History>` snapshots are skipped.

use super::{non_empty, ImportError, ImportReport};
use crate::vault::VaultItem;

pub fn import_keepass_xml(content: &str) -> Result<ImportReport, ImportError> {
    // Position only: parser messages can quote the file, which is full of passwords.
    let doc = roxmltree::Document::parse(content).map_err(|e| ImportError::Malformed(format!("invalid XML at {}", e.pos())))?;
    let root_el = doc.root_element();
    if root_el.tag_name().name() != "KeePassFile" {
        return Err(ImportError::UnknownFormat);
    }

    let recycle_bin_uuid = root_el
        .descendants()
        .find(|n| n.has_tag_name("RecycleBinUUID"))
        .and_then(|n| n.text())
        .map(str::to_string);

    let mut report = ImportReport::default();
    if let Some(root) = root_el.children().find(|n| n.has_tag_name("Root")) {
        for group in root.children().filter(|n| n.has_tag_name("Group")) {
            walk_group(group, recycle_bin_uuid.as_deref(), &mut report);
        }
    }
    Ok(report)
}

fn walk_group(group: roxmltree::Node, recycle_bin_uuid: Option<&str>, report: &mut ImportReport) {
    let uuid = child_text(group, "UUID");
    if recycle_bin_uuid.is_some() && uuid == recycle_bin_uuid {
        return;
    }
    for child in group.children() {
        if child.has_tag_name("Entry") {
            import_entry(child, report);
        } else if child.has_tag_name("Group") {
            walk_group(child, recycle_bin_uuid, report);
        }
    }
}

fn child_text<'a>(node: roxmltree::Node<'a, 'a>, name: &str) -> Option<&'a str> {
    node.children().find(|n| n.has_tag_name(name)).and_then(|n| n.text())
}

fn import_entry(entry: roxmltree::Node, report: &mut ImportReport) {
    let mut title = None;
    let mut username = None;
    let mut password = None;
    let mut url = None;
    let mut notes = None;
    let mut totp = None;
    let mut extra = Vec::new();

    // Only direct <String> children: <History> contains nested <Entry>s
    // whose strings must not leak into the current entry.
    for string in entry.children().filter(|n| n.has_tag_name("String")) {
        let key = child_text(string, "Key").unwrap_or("");
        let value = child_text(string, "Value");
        match key {
            "Title" => title = non_empty(value),
            "UserName" => username = value.map(str::to_string),
            "Password" => password = value.map(str::to_string),
            "URL" => url = non_empty(value),
            "Notes" => notes = non_empty(value),
            "otp" | "TOTP Seed" => totp = non_empty(value),
            other => {
                if let Some(v) = non_empty(value) {
                    extra.push(format!("{other}: {v}"));
                }
            }
        }
    }

    if !extra.is_empty() {
        let extra = extra.join("\n");
        notes = Some(match notes {
            Some(n) => format!("{n}\n\n{extra}"),
            None => extra,
        });
    }

    let username = username.unwrap_or_default();
    let password = password.unwrap_or_default();
    let title = title.unwrap_or_else(|| "Untitled".into());
    if username.is_empty() && password.is_empty() && url.is_none() {
        match notes {
            Some(content) => report.items.push(VaultItem::Note { title, content }),
            None => report.skipped.push(format!("{title}: empty entry")),
        }
        return;
    }
    report.items.push(VaultItem::Login {
        title,
        username,
        password,
        url,
        totp_secret: totp,
        notes,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile>
  <Meta><RecycleBinUUID>BIN=</RecycleBinUUID></Meta>
  <Root>
    <Group>
      <UUID>ROOT=</UUID><Name>Root</Name>
      <Entry>
        <UUID>E1=</UUID>
        <String><Key>Title</Key><Value>Bank</Value></String>
        <String><Key>UserName</Key><Value>roman</Value></String>
        <String><Key>Password</Key><Value ProtectMemory="True">s3cr&lt;t</Value></String>
        <String><Key>URL</Key><Value>https://bank.example</Value></String>
        <String><Key>otp</Key><Value>otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP</Value></String>
        <String><Key>Security question</Key><Value>blue</Value></String>
        <History>
          <Entry>
            <String><Key>Title</Key><Value>Old bank title</Value></String>
            <String><Key>Password</Key><Value>old-password</Value></String>
          </Entry>
        </History>
      </Entry>
      <Group>
        <UUID>SUB=</UUID><Name>Notes</Name>
        <Entry>
          <String><Key>Title</Key><Value>Alarm</Value></String>
          <String><Key>Notes</Key><Value>code 4242</Value></String>
        </Entry>
      </Group>
      <Group>
        <UUID>BIN=</UUID><Name>Recycle Bin</Name>
        <Entry>
          <String><Key>Title</Key><Value>Deleted</Value></String>
          <String><Key>Password</Key><Value>gone</Value></String>
        </Entry>
      </Group>
    </Group>
  </Root>
</KeePassFile>"#;

    #[test]
    fn imports_entries_skipping_history_and_recycle_bin() {
        let report = import_keepass_xml(SAMPLE).unwrap();
        assert_eq!(report.items.len(), 2, "{:?}", report.items);
        match &report.items[0] {
            VaultItem::Login { title, password, totp_secret, notes, .. } => {
                assert_eq!(title, "Bank");
                assert_eq!(password, "s3cr<t");
                assert!(totp_secret.as_deref().unwrap().starts_with("otpauth://"));
                assert_eq!(notes.as_deref(), Some("Security question: blue"));
            }
            other => panic!("expected login, got {other:?}"),
        }
        assert!(matches!(&report.items[1], VaultItem::Note { title, content } if title == "Alarm" && content == "code 4242"));
    }

    #[test]
    fn non_keepass_xml_is_rejected() {
        assert_eq!(import_keepass_xml("<html></html>").err(), Some(ImportError::UnknownFormat));
    }
}
