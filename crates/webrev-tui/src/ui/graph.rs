//! Browse nodes and evidence-backed relations from the latest session snapshot.

use super::theme::{ACCENT, PRIMARY, WARN};
use crate::app::{App, Tab};
use ratatui::{
    layout::{Constraint, Layout, Rect},
    style::{Modifier, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, List, ListItem, Paragraph, Wrap},
    Frame,
};
use webrev_core::model::triage::terminal_text;
use webrev_report::RelationGraph;

pub(super) fn render(frame: &mut Frame, area: Rect, app: &mut App) {
    let split = [Constraint::Percentage(45), Constraint::Percentage(55)];
    let [nodes, relations] = if area.width < 50 {
        Layout::vertical(split).areas(area)
    } else {
        Layout::horizontal(split).areas(area)
    };

    let visible = app.visible_items();
    let graph = app.graph.report.as_ref();
    let mut title = vec![Span::raw(" Graph ")];
    if graph.is_some_and(RelationGraph::is_truncated) {
        title.push(Span::raw("· truncated ").fg(WARN));
    }
    if app.filter.is_empty() {
        title.push(Span::raw(format!("({}) ", visible.len())));
    } else {
        title.push(Span::raw(format!(
            "({}/{}) /{} ",
            visible.len(),
            app.tab_count(Tab::Graph),
            terminal_text(&app.filter)
        )));
    }
    let mut node_block = Block::bordered().title(Line::from(title));
    if !app.graph.details_focused {
        node_block = node_block.border_style(Style::new().fg(PRIMARY));
    }

    if visible.is_empty() {
        let note = if graph.is_none() {
            "Available after the first scan finishes."
        } else if app.tab_count(Tab::Graph) == 0 {
            "No graph nodes in this session."
        } else {
            "No nodes match the filter. Esc clears it."
        };
        frame.render_widget(
            Paragraph::new(note)
                .block(node_block)
                .wrap(Wrap { trim: true }),
            nodes,
        );
    } else {
        let items: Vec<_> = visible
            .iter()
            .map(|row| ListItem::new((*row).clone()))
            .collect();
        let list = List::new(items)
            .block(node_block)
            .highlight_symbol("▶ ")
            .highlight_style(Style::new().add_modifier(Modifier::REVERSED));
        frame.render_stateful_widget(list, nodes, &mut app.list_state);
    }

    let detail_block = Block::bordered().title(" Relations ");
    let Some((graph, (_, node))) = graph.zip(app.selected_graph_node()) else {
        frame.render_widget(detail_block, relations);
        return;
    };
    let detail_block = if app.graph.details_focused {
        detail_block.border_style(Style::new().fg(PRIMARY))
    } else {
        detail_block
    };
    let mut metadata = node.kind.to_owned();
    if let Some(scope) = &node.scope {
        metadata.push_str(" · ");
        metadata.push_str(&terminal_text(scope));
    }
    if let Some(confidence) = node.confidence {
        metadata.push_str(" · evidence=");
        metadata.push_str(confidence.slug());
    }
    let detail = Paragraph::new(vec![
        Line::from(terminal_text(&node.label).fg(ACCENT).bold()),
        Line::from(metadata.dim()),
    ])
    .wrap(Wrap { trim: false });
    let inner = detail_block.inner(relations);
    let header_height = detail
        .line_count(inner.width)
        .min(usize::from(inner.height.saturating_sub(1)));
    let [header, rows] = Layout::vertical([
        Constraint::Length(u16::try_from(header_height).unwrap_or_default()),
        Constraint::Min(0),
    ])
    .areas(inner);

    let entries: Vec<_> = app
        .graph_relations()
        .filter_map(|(neighbor, relation, arrow)| {
            let node = graph.nodes().get(neighbor)?;
            Some(ListItem::new(Line::from(vec![
                Span::from(format!("{arrow} {relation} ")).fg(ACCENT),
                Span::from(terminal_text(&node.label)),
            ])))
        })
        .collect();
    frame.render_widget(detail_block, relations);
    frame.render_widget(detail, header);
    if entries.is_empty() {
        frame.render_widget(Paragraph::new("No relations for this node.").dim(), rows);
    } else {
        let list = List::new(entries)
            .highlight_symbol("▶ ")
            .highlight_style(Style::new().add_modifier(Modifier::REVERSED));
        frame.render_stateful_widget(list, rows, &mut app.graph.relation_state);
    }
}
