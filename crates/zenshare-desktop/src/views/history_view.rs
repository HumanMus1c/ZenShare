//! Transfer history view.

use gpui_kit::assets::IconName;
use gpui_kit::component::Icon;
use gpui_kit::{
    App, FontWeight, Hsla, InteractiveElement as _, IntoElement, ParentElement as _, SharedString,
    StatefulInteractiveElement as _, Styled as _, div, px, rgb,
};
use zenshare_core::history::{TransferDirection, TransferOutcome, TransferRecord};
use zenshare_core::model::format_bytes;

use crate::i18n::brand_accent_rgb;
use crate::theme::Theme;
use crate::views::root::ZenShareRoot;

pub fn render(root: &ZenShareRoot, cx: &App) -> impl IntoElement {
    let mut content = div()
        .id("history-scroll")
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .px(px(16.0))
        .pb(px(16.0))
        .flex()
        .flex_col()
        .gap(px(10.0));

    if root.history.is_empty() {
        return content.child(
            div()
                .p(px(24.0))
                .rounded_xl()
                .bg(Theme::bg_card(cx))
                .border_1()
                .border_color(Theme::border_card(cx))
                .flex()
                .flex_col()
                .items_center()
                .gap(px(8.0))
                .child(
                    Icon::new(IconName::File)
                        .size(px(28.0))
                        .text_color(Theme::text_muted(cx)),
                )
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(Theme::text_primary(cx))
                        .child("暂无传输记录"),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(Theme::text_muted(cx))
                        .child("发送或接收的文件将自动记录在此处"),
                ),
        );
    }

    for rec in &root.history {
        content = content.child(render_record(rec, cx));
    }
    content
}

fn render_record(rec: &TransferRecord, cx: &App) -> impl IntoElement {
    let (status_text, status_color) = match &rec.outcome {
        TransferOutcome::Completed => ("已完成".to_owned(), Theme::success()),
        TransferOutcome::Rejected => (
            if rec.direction == TransferDirection::Receive {
                "已拒绝".to_owned()
            } else {
                "对方拒绝".to_owned()
            },
            Theme::warning(),
        ),
        TransferOutcome::Cancelled => ("已取消".to_owned(), Theme::text_muted(cx)),
        TransferOutcome::Failed { message } => (format!("失败: {message}"), Theme::danger()),
    };

    let primary_file = rec
        .file_names
        .first()
        .cloned()
        .unwrap_or_else(|| "文件".to_owned());
    let title = if rec.file_count > 1 {
        format!("{primary_file} 等 {} 个文件", rec.file_count)
    } else {
        primary_file
    };
    let dir_arrow = match rec.direction {
        TransferDirection::Send => "→",
        TransferDirection::Receive => "←",
    };
    let sub = format!(
        "{dir_arrow} {} ({}) · {}",
        rec.peer_name,
        rec.peer_brand.display_name(),
        format_bytes(rec.total_bytes)
    );
    let badge_bg: Hsla = rgb(brand_accent_rgb(rec.peer_brand)).into();

    div()
        .id(SharedString::from(format!("hist-{}", rec.id)))
        .p(px(12.0))
        .rounded_xl()
        .bg(Theme::bg_card(cx))
        .border_1()
        .border_color(Theme::border_card(cx))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(10.0))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(10.0))
                .min_w_0()
                .flex_1()
                .child(
                    div()
                        .size(px(32.0))
                        .rounded_lg()
                        .bg(badge_bg)
                        .flex()
                        .items_center()
                        .justify_center()
                        .flex_shrink_0()
                        .text_xs()
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(0x00ff_ffff))
                        .child(rec.peer_brand.badge_code()),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(
                            div()
                                .truncate()
                                .text_sm()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(Theme::text_primary(cx))
                                .child(title),
                        )
                        .child(
                            div()
                                .truncate()
                                .text_xs()
                                .text_color(Theme::text_muted(cx))
                                .child(sub),
                        ),
                ),
        )
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(status_color)
                .flex_shrink_0()
                .child(status_text),
        )
}
