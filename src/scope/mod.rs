use anyhow::Result;
use std::collections::HashMap;
use tree_sitter::Node;

#[derive(Debug, Clone)]
pub struct Scope {
    pub id: String,
    pub scope_type: ScopeType,
    pub parent: Option<String>,
    pub children: Vec<String>,
    pub variables: Vec<Variable>,
    pub depth: usize,
    pub start_byte: usize,
    pub end_byte: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ScopeType {
    Global,
    Function,
    Block,
    Class,
    Module,
}

#[derive(Debug, Clone)]
pub struct Variable {
    pub name: String,
    pub kind: VariableKind,
    pub declaration_line: usize,
    pub declaration_column: usize,
    pub declaration_byte: usize,
    pub is_hoisted: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum VariableKind {
    FunctionDeclaration,
    ClassDeclaration,
    Var,
    Let,
    Const,
    Parameter,
}

pub struct ScopeAnalyzer {
    scopes: HashMap<String, Scope>,
    current_scope_id: String,
    scope_counter: usize,
}

impl Default for ScopeAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl ScopeAnalyzer {
    pub fn new() -> Self {
        let mut scopes = HashMap::new();
        let global_scope = Scope {
            id: "global".to_string(),
            scope_type: ScopeType::Global,
            parent: None,
            children: Vec::new(),
            variables: Vec::new(),
            depth: 0,
            start_byte: 0,
            end_byte: usize::MAX,
        };
        scopes.insert("global".to_string(), global_scope);

        Self {
            scopes,
            current_scope_id: "global".to_string(),
            scope_counter: 0,
        }
    }

    pub fn analyze(&mut self, root: Node, source: &str) -> Result<()> {
        if let Some(global) = self.scopes.get_mut("global") {
            global.start_byte = root.start_byte();
            global.end_byte = root.end_byte();
        }
        self.visit_node(root, source)?;
        Ok(())
    }

    fn visit_node(&mut self, node: Node, source: &str) -> Result<()> {
        let mut scope_changed = false;
        let original_scope = self.current_scope_id.clone();

        match node.kind() {
            "variable_declaration" | "lexical_declaration" => {
                self.handle_variable_declaration(node, source)?;
            }
            "function_declaration" | "generator_function_declaration" => {
                self.handle_function_declaration(node, source)?;
                scope_changed = true;
            }
            "function_expression" | "generator_function" => {
                self.handle_function_expression(node, source)?;
                scope_changed = true;
            }
            "method_definition" => {
                self.handle_method_definition(node, source)?;
                scope_changed = true;
            }
            "arrow_function" => {
                self.handle_arrow_function(node, source)?;
                scope_changed = true;
            }
            "class_declaration" => {
                self.handle_class_declaration(node, source)?;
                scope_changed = true;
            }
            "statement_block" | "block_statement" | "class_static_block" => {
                if self.should_create_block_scope(&node) {
                    let block_scope_id = self.create_scope(ScopeType::Block, node);
                    self.current_scope_id = block_scope_id;
                    scope_changed = true;
                }
            }
            "for_in_statement" => {
                self.handle_for_in_statement(node, source)?;
                scope_changed = true;
            }
            "for_of_statement" => {
                self.handle_for_of_statement(node, source)?;
                scope_changed = true;
            }
            "catch_clause" => {
                self.handle_catch_clause(node, source)?;
                scope_changed = true;
            }
            "import_statement" => {
                self.handle_import_statement(node, source)?;
            }
            _ => {}
        }

        // Visit children
        let mut cursor = node.walk();
        if cursor.goto_first_child() {
            loop {
                self.visit_node(cursor.node(), source)?;
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }

        // Restore scope if we changed it
        if scope_changed {
            self.current_scope_id = original_scope;
        }

        Ok(())
    }

    fn handle_function_declaration(&mut self, node: Node, source: &str) -> Result<()> {
        if let Some(name_node) = node.child_by_field_name("name") {
            let name = &source[name_node.byte_range()];
            self.add_variable_to_current_scope(
                name.to_string(),
                VariableKind::FunctionDeclaration,
                name_node.start_position(),
                name_node.start_byte(),
                true, // functions are hoisted
            );
        }

        let function_scope_id = self.create_scope(ScopeType::Function, node);
        self.current_scope_id = function_scope_id;

        if let Some(params) = node.child_by_field_name("parameters") {
            self.handle_parameters(params, source)?;
        }

        Ok(())
    }

    fn handle_function_expression(&mut self, node: Node, source: &str) -> Result<()> {
        let function_scope_id = self.create_scope(ScopeType::Function, node);
        self.current_scope_id = function_scope_id;

        if let Some(name_node) = node.child_by_field_name("name") {
            let name = &source[name_node.byte_range()];
            self.add_variable_to_current_scope(
                name.to_string(),
                VariableKind::FunctionDeclaration,
                name_node.start_position(),
                name_node.start_byte(),
                false,
            );
        }

        if let Some(params) = node.child_by_field_name("parameters") {
            self.handle_parameters(params, source)?;
        }

        Ok(())
    }

    fn handle_arrow_function(&mut self, node: Node, source: &str) -> Result<()> {
        let function_scope_id = self.create_scope(ScopeType::Function, node);
        self.current_scope_id = function_scope_id;

        // Arrow functions can have parameters in two forms:
        // 1. With parentheses: (param) => expr
        // 2. Without parentheses: param => expr
        if let Some(params) = node.child_by_field_name("parameters") {
            self.handle_parameters(params, source)?;
        } else if let Some(param) = node.child_by_field_name("parameter") {
            // Single parameter without parentheses
            if param.kind() == "identifier" {
                let param_name = &source[param.byte_range()];
                self.add_variable_to_current_scope(
                    param_name.to_string(),
                    VariableKind::Parameter,
                    param.start_position(),
                    param.start_byte(),
                    false,
                );
            }
        }

        Ok(())
    }

    fn handle_method_definition(&mut self, node: Node, source: &str) -> Result<()> {
        let function_scope_id = self.create_scope(ScopeType::Function, node);
        self.current_scope_id = function_scope_id;

        if let Some(params) = node.child_by_field_name("parameters") {
            self.handle_parameters(params, source)?;
        }

        Ok(())
    }

    fn handle_parameters(&mut self, params_node: Node, source: &str) -> Result<()> {
        let mut cursor = params_node.walk();
        if cursor.goto_first_child() {
            loop {
                let node = cursor.node();
                match node.kind() {
                    "identifier" => {
                        let param_name = &source[node.byte_range()];
                        self.add_variable_to_current_scope(
                            param_name.to_string(),
                            VariableKind::Parameter,
                            node.start_position(),
                            node.start_byte(),
                            false,
                        );
                    }
                    "object_pattern" | "array_pattern" | "assignment_pattern" | "rest_pattern" => {
                        // Handle destructuring in parameters
                        self.handle_pattern(node, source, VariableKind::Parameter)?;
                    }
                    _ => {}
                }

                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
        Ok(())
    }

    fn handle_pattern(
        &mut self,
        pattern_node: Node,
        source: &str,
        kind: VariableKind,
    ) -> Result<()> {
        match pattern_node.kind() {
            "identifier" | "shorthand_property_identifier_pattern" => {
                let name = &source[pattern_node.byte_range()];
                let is_hoisted = matches!(kind, VariableKind::Var);
                self.add_variable_to_current_scope(
                    name.to_string(),
                    kind,
                    pattern_node.start_position(),
                    pattern_node.start_byte(),
                    is_hoisted,
                );
            }
            "object_pattern" => {
                self.handle_object_pattern(pattern_node, source, kind)?;
            }
            "array_pattern" => {
                self.handle_array_pattern(pattern_node, source, kind)?;
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                if let Some(left) = pattern_node.child_by_field_name("left") {
                    self.handle_pattern(left, source, kind)?;
                }
            }
            "rest_pattern" => {
                if let Some(argument) = pattern_node
                    .child_by_field_name("argument")
                    .or_else(|| pattern_node.named_child(0))
                {
                    self.handle_pattern(argument, source, kind)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_object_pattern(
        &mut self,
        node: Node,
        source: &str,
        kind: VariableKind,
    ) -> Result<()> {
        let mut cursor = node.walk();
        if cursor.goto_first_child() {
            loop {
                let child = cursor.node();
                match child.kind() {
                    "pair_pattern" => {
                        if let Some(value) = child.child_by_field_name("value") {
                            match value.kind() {
                                "identifier" => {
                                    let name = &source[value.byte_range()];
                                    self.add_variable_to_current_scope(
                                        name.to_string(),
                                        kind.clone(),
                                        value.start_position(),
                                        value.start_byte(),
                                        matches!(kind, VariableKind::Var),
                                    );
                                }
                                "object_pattern" | "array_pattern" | "assignment_pattern"
                                | "rest_pattern" => {
                                    self.handle_pattern(value, source, kind.clone())?;
                                }
                                _ => {}
                            }
                        }
                    }
                    "shorthand_property_identifier_pattern" => {
                        let name = &source[child.byte_range()];
                        self.add_variable_to_current_scope(
                            name.to_string(),
                            kind.clone(),
                            child.start_position(),
                            child.start_byte(),
                            matches!(kind, VariableKind::Var),
                        );
                    }
                    "object_assignment_pattern" => {
                        self.handle_pattern(child, source, kind.clone())?;
                    }
                    "rest_pattern" => {
                        self.handle_pattern(child, source, kind.clone())?;
                    }
                    _ => {}
                }

                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
        Ok(())
    }

    fn handle_array_pattern(&mut self, node: Node, source: &str, kind: VariableKind) -> Result<()> {
        let mut cursor = node.walk();
        if cursor.goto_first_child() {
            loop {
                let child = cursor.node();
                match child.kind() {
                    "identifier" => {
                        let name = &source[child.byte_range()];
                        self.add_variable_to_current_scope(
                            name.to_string(),
                            kind.clone(),
                            child.start_position(),
                            child.start_byte(),
                            matches!(kind, VariableKind::Var),
                        );
                    }
                    "object_pattern" | "array_pattern" | "assignment_pattern" | "rest_pattern" => {
                        self.handle_pattern(child, source, kind.clone())?;
                    }
                    _ => {}
                }

                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
        Ok(())
    }

    fn handle_variable_declaration(&mut self, node: Node, source: &str) -> Result<()> {
        let kind = match node.kind() {
            "variable_declaration" => VariableKind::Var,
            "lexical_declaration" => {
                // Check first token to determine let vs const
                if let Some(first_child) = node.child(0) {
                    if &source[first_child.byte_range()] == "const" {
                        VariableKind::Const
                    } else {
                        VariableKind::Let
                    }
                } else {
                    VariableKind::Let
                }
            }
            _ => return Ok(()),
        };

        // Find all variable declarators
        let mut cursor = node.walk();
        if cursor.goto_first_child() {
            loop {
                if cursor.node().kind() == "variable_declarator" {
                    if let Some(name_node) = cursor.node().child_by_field_name("name") {
                        match name_node.kind() {
                            "identifier" => {
                                let name = &source[name_node.byte_range()];
                                self.add_variable_to_current_scope(
                                    name.to_string(),
                                    kind.clone(),
                                    name_node.start_position(),
                                    name_node.start_byte(),
                                    matches!(kind, VariableKind::Var),
                                );
                            }
                            "object_pattern" | "array_pattern" => {
                                self.handle_pattern(name_node, source, kind.clone())?;
                            }
                            _ => {}
                        }
                    }
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }

        Ok(())
    }

    fn handle_class_declaration(&mut self, node: Node, source: &str) -> Result<()> {
        if let Some(name_node) = node.child_by_field_name("name") {
            let name = &source[name_node.byte_range()];
            self.add_variable_to_current_scope(
                name.to_string(),
                VariableKind::ClassDeclaration,
                name_node.start_position(),
                name_node.start_byte(),
                false,
            );
        }

        let class_scope_id = self.create_scope(ScopeType::Class, node);
        self.current_scope_id = class_scope_id;

        Ok(())
    }

    fn handle_for_in_statement(&mut self, node: Node, source: &str) -> Result<()> {
        let loop_scope_id = self.create_scope(ScopeType::Block, node);
        self.current_scope_id = loop_scope_id;
        // Tree-sitter places the declaration keyword and pattern directly on
        // for-in/of, without a variable_declarator child. A bare left operand
        // is an assignment and must not introduce a new binding.
        let kind = node
            .child_by_field_name("kind")
            .and_then(|token| match token.kind() {
                "const" => Some(VariableKind::Const),
                "let" => Some(VariableKind::Let),
                "var" => Some(VariableKind::Var),
                _ => None,
            });
        if let (Some(kind), Some(left)) = (kind, node.child_by_field_name("left")) {
            self.handle_pattern(left, source, kind)?;
        }
        Ok(())
    }

    fn handle_for_of_statement(&mut self, node: Node, source: &str) -> Result<()> {
        // Same logic as for-in
        self.handle_for_in_statement(node, source)
    }

    fn handle_catch_clause(&mut self, node: Node, source: &str) -> Result<()> {
        let catch_scope_id = self.create_scope(ScopeType::Block, node);
        self.current_scope_id = catch_scope_id;

        if let Some(param) = node.child_by_field_name("parameter") {
            self.handle_pattern(param, source, VariableKind::Parameter)?;
        }

        Ok(())
    }

    fn handle_import_statement(&mut self, node: Node, source: &str) -> Result<()> {
        let mut cursor = node.walk();
        if cursor.goto_first_child() {
            loop {
                let child = cursor.node();
                if child.kind() == "import_clause" {
                    // Handle various import forms
                    let mut clause_cursor = child.walk();
                    if clause_cursor.goto_first_child() {
                        loop {
                            let import_child = clause_cursor.node();
                            match import_child.kind() {
                                "identifier" => {
                                    // default import
                                    let import_name = &source[import_child.byte_range()];
                                    self.add_variable_to_current_scope(
                                        import_name.to_string(),
                                        VariableKind::Const,
                                        import_child.start_position(),
                                        import_child.start_byte(),
                                        false,
                                    );
                                }
                                "namespace_import" => {
                                    // import * as name
                                    // The identifier is the third child (after * and as)
                                    if let Some(identifier) = import_child.child(2) {
                                        if identifier.kind() == "identifier" {
                                            let import_name = &source[identifier.byte_range()];
                                            self.add_variable_to_current_scope(
                                                import_name.to_string(),
                                                VariableKind::Const,
                                                identifier.start_position(),
                                                identifier.start_byte(),
                                                false,
                                            );
                                        }
                                    }
                                }
                                "named_imports" => {
                                    // import { a, b as c }
                                    for j in 0..import_child.child_count() {
                                        if let Some(import_spec) = import_child.child(j) {
                                            if import_spec.kind() == "import_specifier" {
                                                let binding = if let Some(alias) =
                                                    import_spec.child_by_field_name("alias")
                                                {
                                                    alias
                                                } else if let Some(name) =
                                                    import_spec.child_by_field_name("name")
                                                {
                                                    name
                                                } else {
                                                    continue;
                                                };
                                                let name = &source[binding.byte_range()];
                                                self.add_variable_to_current_scope(
                                                    name.to_string(),
                                                    VariableKind::Const,
                                                    binding.start_position(),
                                                    binding.start_byte(),
                                                    false,
                                                );
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                            if !clause_cursor.goto_next_sibling() {
                                break;
                            }
                        }
                    }
                }

                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }

        Ok(())
    }

    fn should_create_block_scope(&self, node: &Node) -> bool {
        if let Some(parent) = node.parent() {
            !matches!(
                parent.kind(),
                "function_declaration"
                    | "generator_function_declaration"
                    | "function_expression"
                    | "generator_function"
                    | "arrow_function"
                    | "method_definition"
            )
        } else {
            false
        }
    }

    fn create_scope(&mut self, scope_type: ScopeType, node: Node) -> String {
        self.scope_counter += 1;
        let scope_id = format!("scope_{}", self.scope_counter);

        let current_scope = self.scopes.get(&self.current_scope_id).unwrap();
        let depth = current_scope.depth + 1;

        let new_scope = Scope {
            id: scope_id.clone(),
            scope_type,
            parent: Some(self.current_scope_id.clone()),
            children: Vec::new(),
            variables: Vec::new(),
            depth,
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
        };

        self.scopes.insert(scope_id.clone(), new_scope);

        // Add to parent's children
        if let Some(parent_scope) = self.scopes.get_mut(&self.current_scope_id) {
            parent_scope.children.push(scope_id.clone());
        }

        scope_id
    }

    fn add_variable_to_current_scope(
        &mut self,
        name: String,
        kind: VariableKind,
        position: tree_sitter::Point,
        declaration_byte: usize,
        is_hoisted: bool,
    ) {
        // Add variable to current scope
        let target_scope_id = if matches!(kind, VariableKind::Var) {
            self.nearest_function_or_global_scope()
        } else {
            self.current_scope_id.clone()
        };

        if let Some(scope) = self.scopes.get_mut(&target_scope_id) {
            scope.variables.push(Variable {
                name,
                kind,
                declaration_line: position.row,
                declaration_column: position.column,
                declaration_byte,
                is_hoisted,
            });
        }
    }

    fn nearest_function_or_global_scope(&self) -> String {
        let mut scope_id = self.current_scope_id.as_str();
        loop {
            let Some(scope) = self.scopes.get(scope_id) else {
                return "global".to_string();
            };
            if matches!(scope.scope_type, ScopeType::Function | ScopeType::Global) {
                return scope.id.clone();
            }
            let Some(parent) = scope.parent.as_deref() else {
                return "global".to_string();
            };
            scope_id = parent;
        }
    }

    pub fn innermost_scope_at(&self, byte: usize) -> String {
        self.scopes
            .values()
            .filter(|scope| scope.start_byte <= byte && byte < scope.end_byte)
            .max_by_key(|scope| scope.depth)
            .map(|scope| scope.id.clone())
            .unwrap_or_else(|| "global".to_string())
    }

    pub fn get_scopes(&self) -> &HashMap<String, Scope> {
        &self.scopes
    }

    pub fn resolved_identifiers<'a>(
        &self,
        node: Node<'a>,
        source: &str,
    ) -> Vec<IdentifierInfo<'a>> {
        let index = BindingIndex::new(&self.scopes);
        let mut output = Vec::new();
        Self::collect_identifiers(node, source, "global", &index, &mut output);
        output
    }

    fn collect_identifiers<'a>(
        node: Node<'a>,
        source: &str,
        scope: &str,
        index: &BindingIndex<'_>,
        output: &mut Vec<IdentifierInfo<'a>>,
    ) {
        if matches!(
            node.kind(),
            "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) {
            let text = &source[node.byte_range()];
            let owner = index
                .declarations
                .get(&node.start_byte())
                .copied()
                .or_else(|| {
                    is_lexical_reference(node)
                        .then(|| index.resolve(text, scope))
                        .flatten()
                });
            if let Some((scope_id, variable)) = owner {
                output.push(IdentifierInfo {
                    node,
                    text: text.to_string(),
                    scope_id: scope_id.to_string(),
                    declaration_byte: variable.declaration_byte,
                });
            }
        }
        let child_scope = index
            .children
            .get(&(scope, node.start_byte(), node.end_byte()));
        for child in node.children(&mut node.walk()) {
            Self::collect_identifiers(
                child,
                source,
                child_scope.copied().unwrap_or(scope),
                index,
                output,
            );
        }
    }
}

#[derive(Debug)]
pub struct IdentifierInfo<'a> {
    pub node: Node<'a>,
    pub text: String,
    pub scope_id: String,
    pub declaration_byte: usize,
}

struct BindingIndex<'a> {
    declarations: HashMap<usize, (&'a str, &'a Variable)>,
    names: HashMap<&'a str, HashMap<&'a str, &'a Variable>>,
    scopes: &'a HashMap<String, Scope>,
    children: HashMap<(&'a str, usize, usize), &'a str>,
}

impl<'a> BindingIndex<'a> {
    fn new(scopes: &'a HashMap<String, Scope>) -> Self {
        let mut index = Self {
            declarations: HashMap::new(),
            names: HashMap::new(),
            scopes,
            children: HashMap::new(),
        };
        for scope in scopes.values() {
            let names = index.names.entry(scope.id.as_str()).or_default();
            for variable in &scope.variables {
                index
                    .declarations
                    .insert(variable.declaration_byte, (&scope.id, variable));
                names.entry(&variable.name).or_insert(variable);
            }
            if let Some(parent) = &scope.parent {
                index.children.insert(
                    (parent.as_str(), scope.start_byte, scope.end_byte),
                    &scope.id,
                );
            }
        }
        index
    }

    fn resolve(&self, name: &str, from_scope: &str) -> Option<(&'a str, &'a Variable)> {
        let mut scope = self.scopes.get(from_scope)?;
        loop {
            if let Some(variable) = self
                .names
                .get(scope.id.as_str())
                .and_then(|names| names.get(name))
            {
                return Some((&scope.id, variable));
            }
            scope = self.scopes.get(scope.parent.as_ref()?)?;
        }
    }
}

pub(crate) fn is_lexical_reference(node: Node<'_>) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        if parent.kind() == "import_statement" {
            return false;
        }
        if parent.kind() == "export_specifier"
            && parent.child_by_field_name("alias") == Some(current)
        {
            return false;
        }
        if !matches!(
            parent.kind(),
            "parenthesized_expression" | "export_specifier"
        ) {
            break;
        }
        current = parent;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::JsParser;

    #[test]
    fn test_simple_scope() {
        let source = "function add(a, b) { return a + b; }";

        let mut parser = JsParser::new().unwrap();
        let tree = parser.parse(source).unwrap();

        let mut analyzer = ScopeAnalyzer::new();
        analyzer.analyze(tree.root_node(), source).unwrap();

        let scopes = analyzer.get_scopes();
        assert!(scopes.contains_key("global"));
        let fn_scope = scopes
            .values()
            .find(|scope| matches!(scope.scope_type, ScopeType::Function))
            .expect("function scope");
        assert_eq!(fn_scope.variables.len(), 2);
        assert_eq!(fn_scope.variables[0].name, "a");
        assert_eq!(fn_scope.variables[1].name, "b");
    }

    #[test]
    fn duplicate_function_names_have_distinct_scopes() {
        let source = "function a(x) { function a(y) { return y; } return a(x); }";
        let mut parser = JsParser::new().unwrap();
        let tree = parser.parse(source).unwrap();
        let mut analyzer = ScopeAnalyzer::new();
        analyzer.analyze(tree.root_node(), source).unwrap();

        let function_scopes: Vec<_> = analyzer
            .get_scopes()
            .values()
            .filter(|scope| matches!(scope.scope_type, ScopeType::Function))
            .collect();
        assert_eq!(function_scopes.len(), 2);
        assert_ne!(function_scopes[0].id, function_scopes[1].id);
    }

    #[test]
    fn test_import_scope() {
        let source = r#"import * as WbB from "path";"#;

        let mut parser = JsParser::new().unwrap();
        let tree = parser.parse(source).unwrap();

        let mut analyzer = ScopeAnalyzer::new();
        analyzer.analyze(tree.root_node(), source).unwrap();

        let scopes = analyzer.get_scopes();
        let global_scope = &scopes["global"];

        println!("Global scope variables: {:?}", global_scope.variables);
        assert!(global_scope.variables.iter().any(|v| v.name == "WbB"));
    }

    #[test]
    fn for_in_and_of_header_bindings_use_declaration_kind_and_scope() {
        for (header, names, kind, scope_type, hoisted) in [
            (
                "const item of xs",
                vec!["item"],
                VariableKind::Const,
                ScopeType::Block,
                false,
            ),
            (
                "let item in xs",
                vec!["item"],
                VariableKind::Let,
                ScopeType::Block,
                false,
            ),
            (
                "var item of xs",
                vec!["item"],
                VariableKind::Var,
                ScopeType::Function,
                true,
            ),
            (
                "const {value: item, extra} of xs",
                vec!["item", "extra"],
                VariableKind::Const,
                ScopeType::Block,
                false,
            ),
            (
                "let [first, ...rest] of xs",
                vec!["first", "rest"],
                VariableKind::Let,
                ScopeType::Block,
                false,
            ),
            (
                "var {value: item} in xs",
                vec!["item"],
                VariableKind::Var,
                ScopeType::Function,
                true,
            ),
            (
                "const {value = fallback, ...rest} of xs",
                vec!["value", "rest"],
                VariableKind::Const,
                ScopeType::Block,
                false,
            ),
            (
                "let {outer: {inner = fallback}} of xs",
                vec!["inner"],
                VariableKind::Let,
                ScopeType::Block,
                false,
            ),
            (
                "let [head = fallback, ...tail] of xs",
                vec!["head", "tail"],
                VariableKind::Let,
                ScopeType::Block,
                false,
            ),
        ] {
            let source = format!("function sample(xs) {{ for ({header}) {{ sink(xs); }} }}");
            let mut parser = JsParser::new().unwrap();
            let tree = parser.parse(&source).unwrap();
            let mut analyzer = ScopeAnalyzer::new();
            analyzer.analyze(tree.root_node(), &source).unwrap();
            for name in names {
                let holders = analyzer
                    .get_scopes()
                    .values()
                    .filter(|scope| scope.variables.iter().any(|variable| variable.name == name))
                    .collect::<Vec<_>>();
                assert_eq!(holders.len(), 1, "{header}: {name}");
                assert_eq!(holders[0].scope_type, scope_type, "{header}: {name}");
                let binding = holders[0]
                    .variables
                    .iter()
                    .find(|v| v.name == name)
                    .unwrap();
                assert_eq!(binding.kind, kind, "{header}: {name}");
                assert_eq!(binding.is_hoisted, hoisted, "{header}: {name}");
            }
        }
    }

    #[test]
    fn bare_for_in_and_of_heads_assign_existing_bindings() {
        for operator in ["of", "in"] {
            let source = format!(
                "function sample(xs) {{ let item; for (item {operator} xs) {{ sink(item); }} }}"
            );
            let mut parser = JsParser::new().unwrap();
            let tree = parser.parse(&source).unwrap();
            let mut analyzer = ScopeAnalyzer::new();
            analyzer.analyze(tree.root_node(), &source).unwrap();
            let holders = analyzer
                .get_scopes()
                .values()
                .filter(|scope| {
                    scope
                        .variables
                        .iter()
                        .any(|variable| variable.name == "item")
                })
                .collect::<Vec<_>>();
            assert_eq!(holders.len(), 1, "{source}");
            assert_eq!(holders[0].scope_type, ScopeType::Function);
            assert_eq!(
                holders[0]
                    .variables
                    .iter()
                    .find(|v| v.name == "item")
                    .unwrap()
                    .kind,
                VariableKind::Let
            );
        }
    }
}
