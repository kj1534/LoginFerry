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
        ui.column().fill().gap(8).children(|ui| {
            ui.row().w_fill().items_center().gap(8).children(|ui| {
                ui.heading("操作记录");
                ui.spacer();
                if button(ui, "刷新记录", self.task.active() || blocked(model, None)) {
                    self.task
                        .start(model, None, "读取操作记录", commands::list_operations);
                }
            });
            if (self.refresh_on_open || (self.records.is_none() && self.task.message.is_none()))
                && !self.task.active()
                && !blocked(model, None)
            {
                self.refresh_on_open = false;
                self.task
                    .start(model, None, "读取操作记录", commands::list_operations);
            }
            super::preferences::fixed_task_feedback(ui, &self.task, "history-feedback");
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
            ui.row()
                .w_fill()
                .gap(10)
                .items_center()
                .flex_wrap()
                .children(|ui| {
                    ui.column().w(200).children(|ui| {
                        ui.select(&mut self.selected, &options)
                            .aria_label("按设备筛选")
                            .w_fill();
                    });
                    ui.checkbox(&mut self.failed, "只看失败");
                    ui.spacer();
                    let count = records
                        .iter()
                        .filter(|r| {
                            (!self.failed || !r.ok)
                                && (self.selected.is_empty()
                                    || r.node_id.as_deref() == Some(&self.selected))
                        })
                        .count();
                    ui.text(format_args!("{count} / {} 条记录", records.len()))
                        .text_sm()
                        .muted();
                });
            ui.separator();
            ui.scroll().fill().gap(0).pr(6).children(|ui| {
                let mut count = 0;
                for record in records.iter().filter(|r| {
                    (!self.failed || !r.ok)
                        && (self.selected.is_empty()
                            || r.node_id.as_deref() == Some(&self.selected))
                }) {
                    count += 1;
                    ui.key(("operation", &record.id), |ui| {
                        ui.column()
                            .w_fill()
                            .max_w(1000)
                            .gap(5)
                            .py(8)
                            .children(|ui| {
                                let pending = matches!(
                                    record.action.as_str(),
                                    "switch_codex_intent_pending" | "switch_agy_intent_pending"
                                );
                                let open = self.expanded.as_deref() == Some(&record.id);
                                ui.row().w_fill().items_center().gap(8).children(|ui| {
                                    if pending {
                                        ui.badge("发送前留档");
                                    } else if record.ok {
                                        ui.badge("成功").success();
                                    } else {
                                        ui.badge("失败").warning();
                                    }
                                    if record.dry_run {
                                        ui.badge("预演");
                                    }
                                    let context = format!(
                                        "{} · {}",
                                        record.at,
                                        record.node_name.as_deref().unwrap_or("本机桌面")
                                    );
                                    ui.text(&context)
                                        .text_sm()
                                        .muted()
                                        .truncate()
                                        .tooltip(&context)
                                        .w_fill();
                                    if ui
                                        .button(if open { "收起详情" } else { "详情" })
                                        .small()
                                        .ghost()
                                        .clicked()
                                    {
                                        self.expanded =
                                            if open { None } else { Some(record.id.clone()) };
                                    }
                                });
                                // Summary is never hidden behind the details toggle.
                                ui.text(&record.summary).w_fill();
                                if self.expanded.as_deref() == Some(&record.id) {
                                    let detail = record.detail.as_deref().unwrap_or("没有更多信息");
                                    // Persisted operation details have already been redacted by
                                    // the store. Redact again before display/clipboard without
                                    // adding a new source of arbitrary provider output.
                                    let detail = acct_transport::redact::redact_text(detail, &[]);
                                    ui.column()
                                        .w_fill()
                                        .gap(6)
                                        .p(8)
                                        .bg_muted()
                                        .rounded_md()
                                        .children(|ui| {
                                            ui.text(&detail).text_sm().w_fill().selectable();
                                            if button(ui, "复制已脱敏详情", false) {
                                                ui.copy_text(&detail);
                                            }
                                        });
                                }
                            });
                    });
                    ui.separator();
                }
                if count == 0 {
                    ui.text("没有符合条件的记录。").muted();
                }
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cpui_test::{Harness, Role, Setup};

    #[test]
    fn history_scroll_preserves_filters_and_reaches_long_details_without_real_reads() {
        struct Demo {
            history: History,
            model: Model,
        }
        impl cpui::App for Demo {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                ui.column().fill().children(|ui| {
                    ui.column().w_fill().h(48);
                    ui.row().fill().children(|ui| {
                        ui.column().w(206).h_fill();
                        ui.column().fill().p(12).gap(8).children(|ui| {
                            ui.heading("设置");
                            ui.row().w_fill().h(30);
                            self.history.render(ui, &mut self.model);
                        });
                    });
                    ui.column().w_fill().h(34);
                });
            }
        }
        fn capture(h: &Harness<Demo>, name: &str) {
            if let Some(dir) = std::env::var_os("LOGIN_FERRY_DEMO_CAPTURE_DIR") {
                let img = h.snapshot();
                let rgba = img
                    .pixels
                    .iter()
                    .flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8, 255])
                    .collect::<Vec<_>>();
                std::fs::write(
                    std::path::PathBuf::from(dir).join(format!("{name}.png")),
                    cpui_render::png::encode(img.width, img.height, &rgba),
                )
                .unwrap();
            }
        }
        for (w, h) in [(900., 600.), (1280., 800.)] {
            let model = Model::new(true);
            let records = (0..30)
                .map(|i| OperationRecord {
                    id: format!("fixture-{i}"),
                    at: "2026-12-29T00:00:00Z".into(),
                    action: if i == 0 {
                        "switch_codex_intent_pending"
                    } else {
                        "fixture"
                    }
                    .into(),
                    node_id: None,
                    node_name: None,
                    dry_run: i == 1,
                    ok: i % 2 == 0,
                    summary: format!("合成操作 {i:02}"),
                    detail: Some(format!("合成详情 {i:02}，可以复制。")),
                })
                .collect();
            let mut a = Harness::with(
                Setup::new().size(w, h),
                Demo {
                    history: History {
                        records: Some(records),
                        ..History::default()
                    },
                    model,
                },
            );
            let refresh = a.get(Role::Button, "刷新记录");
            assert!(refresh.node.is_disabled());
            let pinned = refresh.rect();
            let filter = a.get(Role::CheckBox, "只看失败").rect();
            assert!(a.find(Role::Label, "发送前留档").is_some());
            assert!(a.find(Role::Label, "预演").is_some());
            let first = a.get(Role::Label, "合成操作 00").rect();
            assert!(first.y + first.h <= h);
            capture(&a, &format!("history-{w:.0}x{h:.0}-top"));
            a.scroll_at((first.x + 12., first.y + 12.), 0., 10_000.);
            a.frame();
            assert_eq!(a.get(Role::Button, "刷新记录").rect(), pinned);
            assert_eq!(a.get(Role::CheckBox, "只看失败").rect(), filter);
            let last = a.get(Role::Label, "合成操作 29").rect();
            assert!(last.y >= 0. && last.y + last.h <= h, "clipped {last:?}");
            // The last result's details are rendered in the bounded list.
            a.app.history.expanded = Some("fixture-29".into());
            a.frame();
            a.scroll_at((last.x + 10., last.y + 5.), 0., 10_000.);
            a.frame();
            assert!(a.find(Role::Label, "合成详情 29，可以复制。").is_some());
            let copy = a.get(Role::Button, "复制已脱敏详情").rect();
            assert!(copy.y >= 0. && copy.y + copy.h <= h);
            capture(&a, &format!("history-{w:.0}x{h:.0}-detail"));
            // Use the same post-refresh failure classifier without dispatching
            // any real operation/history reads, while the list is at its end.
            a.app.history.task.set_error(
                "读取操作记录失败（合成）
请重新核对读取权限；此前记录保持不变。"
                    .into(),
            );
            a.frame();
            let feedback = a.get(Role::Label, "读取操作记录失败（合成）").rect();
            assert!(feedback.y >= pinned.y && feedback.y + feedback.h < h);
            assert_eq!(a.get(Role::Button, "刷新记录").rect(), pinned);
            assert!(a.find(Role::Label, "合成操作 29").is_some());
            let details = a.get(Role::Button, "查看操作详情").rect();
            assert!(details.y >= 0. && details.y + details.h <= h);
            capture(&a, &format!("history-{w:.0}x{h:.0}-refresh-error"));
            a.click(Role::Button, "查看操作详情");
            assert!(a.find(Role::Button, "复制错误详情").is_some());
            a.click(Role::Button, "关闭");
            a.click(Role::CheckBox, "只看失败");
            assert!(a.find(Role::Label, "合成操作 00").is_none());
            assert!(a.find(Role::Label, "合成操作 29").is_some());
            assert_eq!(a.get(Role::Button, "刷新记录").rect(), pinned);
        }
    }
}
