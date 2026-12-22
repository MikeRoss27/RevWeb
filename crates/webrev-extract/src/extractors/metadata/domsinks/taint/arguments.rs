//! `arguments[i]` arity scan (PR3 #75).

use swc_core::ecma::ast::{ArrowExpr, Class, Expr, Function, Stmt};
use swc_core::ecma::visit::{Visit, VisitWith};

/// Highest literal `arguments[i]` index used directly in a body
/// (not inside a nested function, whose `arguments` is its own),
/// plus one: the effective arity a summary must cover even when
/// fewer parameters are declared (PR3 #75).
pub(in super::super) fn arguments_arity(stmts: &[Stmt]) -> usize {
    #[derive(Default)]
    struct Scan {
        arity: usize,
    }
    impl Visit for Scan {
        fn visit_member_expr(&mut self, member: &swc_core::ecma::ast::MemberExpr) {
            if let Expr::Ident(id) = &*member.obj {
                if id.sym.as_ref() == "arguments" {
                    if let swc_core::ecma::ast::MemberProp::Computed(computed) = &member.prop {
                        if let Expr::Lit(swc_core::ecma::ast::Lit::Num(num)) = &*computed.expr {
                            if num.value >= 0.0 && num.value < 16.0 {
                                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                                let index = num.value as usize;
                                self.arity = self.arity.max(index + 1);
                            }
                        }
                    }
                }
            }
            member.visit_children_with(self);
        }
        fn visit_function(&mut self, _: &Function) {}
        fn visit_arrow_expr(&mut self, _: &ArrowExpr) {}
        fn visit_class(&mut self, _: &Class) {}
    }
    let mut scan = Scan::default();
    for stmt in stmts {
        stmt.visit_with(&mut scan);
    }
    scan.arity
}
