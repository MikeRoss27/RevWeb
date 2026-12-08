//! Graph snapshot and selection derived from completed session reports.

use super::{App, Tab};
use ratatui::widgets::ListState;
use webrev_core::model::triage::terminal_text;
use webrev_report::{GraphNode, RelationGraph};

#[derive(Default)]
pub(crate) struct GraphView {
    pub(crate) report: Option<RelationGraph>,
    pub(super) rows: Vec<String>,
    node_ids: Vec<String>,
    pub(crate) details_focused: bool,
    pub(crate) relation_state: ListState,
    pub(super) history: Vec<GraphPosition>,
}

pub(super) struct GraphPosition {
    filter: String,
    nodes: ListState,
    relations: ListState,
}

impl App {
    pub(super) fn set_graph(&mut self, report: RelationGraph) {
        self.reset_graph_navigation();
        let (node_ids, rows) = report
            .nodes()
            .iter()
            .map(|(id, node)| {
                (
                    id.clone(),
                    format!("{}  {}", node.kind, terminal_text(&node.label)),
                )
            })
            .unzip();
        self.graph = GraphView {
            report: Some(report),
            rows,
            node_ids,
            ..GraphView::default()
        };
        if self.tab == Tab::Graph {
            self.select_first_graph_node();
        }
    }

    pub(crate) fn selected_graph_node(&self) -> Option<(&str, &GraphNode)> {
        let selected = self.list_state.selected()?;
        let source = *self.visible_source_indices().get(selected)?;
        let id = self.graph.node_ids.get(source)?;
        Some((id, self.graph.report.as_ref()?.nodes().get(id)?))
    }

    pub(super) fn select_first_graph_node(&mut self) {
        self.reset_graph_relations();
        self.list_state.select(None);
        if self.current_len() > 0 {
            self.list_state.select_first();
        }
    }

    pub(crate) fn graph_relations(
        &self,
    ) -> impl Iterator<Item = (&str, &'static str, &'static str)> {
        let current = self.selected_graph_node().map(|(id, _)| id);
        self.graph.report.iter().flat_map(move |graph| {
            graph
                .edges()
                .iter()
                .filter_map(move |(source, target, relation)| {
                    if current == Some(source.as_str()) {
                        Some((target.as_str(), *relation, "→"))
                    } else if current == Some(target.as_str()) {
                        Some((source.as_str(), *relation, "←"))
                    } else {
                        None
                    }
                })
        })
    }

    pub(super) fn reset_graph_navigation(&mut self) {
        if let Some(position) = self.graph.history.first() {
            self.filter.clone_from(&position.filter);
        }
        self.graph.history.clear();
    }

    pub(super) fn reset_graph_relations(&mut self) {
        self.graph.details_focused = false;
        self.graph.relation_state = ListState::default();
    }

    pub(super) fn open_graph_relation(&mut self) {
        if !self.graph.details_focused {
            if self.graph_relations().next().is_some() {
                self.graph.details_focused = true;
                self.graph.relation_state.select_first();
            }
            return;
        }

        let Some(neighbor) = self
            .graph
            .relation_state
            .selected()
            .and_then(|index| self.graph_relations().nth(index))
            .and_then(|(id, _, _)| {
                self.graph
                    .node_ids
                    .binary_search_by(|node| node.as_str().cmp(id))
                    .ok()
            })
        else {
            return;
        };
        let position = GraphPosition {
            filter: self.filter.clone(),
            nodes: self.list_state,
            relations: self.graph.relation_state,
        };
        let visible = self.visible_source_indices();
        let index = visible
            .iter()
            .position(|&source| source == neighbor)
            .unwrap_or_else(|| {
                self.filter.clear();
                neighbor
            });
        self.graph.history.push(position);
        self.list_state = ListState::default().with_selected(Some(index));
        self.reset_graph_relations();
    }

    pub(super) fn back_in_graph(&mut self) -> bool {
        if self.graph.details_focused {
            self.reset_graph_relations();
        } else if let Some(position) = self.graph.history.pop() {
            self.filter = position.filter;
            self.list_state = position.nodes;
            self.graph.relation_state = position.relations;
            self.graph.details_focused = true;
        } else {
            return false;
        }
        true
    }

    pub(crate) fn graph_can_go_back(&self) -> bool {
        !self.graph.history.is_empty()
    }
}
