use super::*;
use crate::{commands, store::OperationRecord};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct History {
    task: Task<Vec<OperationRecord>>,
    records: Option<Vec<OperationRecord>>,
    selected: String,
    failed: bool,
    expanded: Option<String>,
    refresh_on_open: bool,
}
impl History {
    pub(super) fn enter(&mut self) {
        self.refresh_on_open = true;
    }
    pub(super) fn update(&mut self, model: &mut Model) {
        if let Some(mut records) = self.task.poll(model) {
            records.sort_by(|a, b| b.at.cmp(&a.at));
            self.records = Some(records);
        }
    }
    pub(super) fn render(&mut self, ui: &mut Ui<'_>, model: &mut Model) {
        ui.heading("操作记录");
        if button(ui, "刷新记录", self.task.active() || blocked(model, None)) {
            self.task
                .start(model, None, "读取操作记录", commands::list_operations);
        }
        if (self.refresh_on_open || (self.records.is_none() && self.task.message.is_none()))
            && !self.task.active()
            && !blocked(model, None)
        {
            self.refresh_on_open = false;
            self.task
                .start(model, None, "读取操作记录", commands::list_operations);
        }
        self.task.status(ui);
        let Some(records) = &self.records else {
            return;
        };
        let mut options = BTreeMap::new();
        for n in &model.nodes {
            options.insert(n.id.clone(), n.name.clone());
        }
        for r in records {
            if let Some(id) = &r.node_id {
                options
                    .entry(id.clone())
                    .or_insert_with(|| r.node_name.clone().unwrap_or_else(|| id.clone()));
            }
        }
        let mut options: Vec<_> = options.into_iter().collect();
        options.insert(0, (String::new(), "全部设备".into()));
        ui.row().gap(6).children(|ui| {
            ui.select(&mut self.selected, &options)
                .aria_label("按设备筛选");
            ui.checkbox(&mut self.failed, "只看失败");
        });
        let mut count = 0;
        for record in records.iter().filter(|r| {
            (!self.failed || !r.ok)
                && (self.selected.is_empty() || r.node_id.as_deref() == Some(&self.selected))
        }) {
            count += 1;
            ui.key(("operation", &record.id), |ui| {
                ui.text(format!(
                    "{} · {} · {}",
                    record.at,
                    record.node_name.as_deref().unwrap_or("本机桌面"),
                    if matches!(
                        record.action.as_str(),
                        "switch_codex_intent_pending" | "switch_agy_intent_pending"
                    ) {
                        "发送前留档"
                    } else if record.ok {
                        "成功"
                    } else {
                        "失败"
                    }
                ))
                .muted()
                .w_fill();
                ui.text(format!(
                    "{}{}",
                    record.summary,
                    if record.dry_run { "（预演）" } else { "" }
                ))
                .w_fill();
                let open = self.expanded.as_deref() == Some(&record.id);
                if button(ui, if open { "收起详情" } else { "详情" }, false) {
                    self.expanded = if open { None } else { Some(record.id.clone()) };
                }
                if self.expanded.as_deref() == Some(&record.id) {
                    let detail = record.detail.as_deref().unwrap_or("没有更多信息");
                    ui.text(detail).w_fill().selectable();
                    if button(ui, "复制已脱敏详情", false) {
                        ui.copy_text(detail);
                    }
                }
            });
            ui.separator();
        }
        if count == 0 {
            ui.text("没有符合条件的记录。").muted();
        }
    }
}
