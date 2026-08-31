#include "dryc/semantic.hpp"
#include "dryc/fingerprint.hpp"
#include "clang_dependency_scanner_compat.hpp"

#include <algorithm>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

#ifdef DRYC_HAVE_CLANG
#include <clang/AST/ASTConsumer.h>
#include <clang/AST/Decl.h>
#include <clang/AST/Expr.h>
#include <clang/AST/RecursiveASTVisitor.h>
#include <clang/Analysis/CFG.h>
#include <clang/Analysis/CloneDetection.h>
#include <clang/Basic/SourceManager.h>
#include <clang/Basic/Version.h>
#include <clang/Frontend/CompilerInstance.h>
#include <clang/Frontend/FrontendAction.h>
#include <clang/Lex/PPCallbacks.h>
#include <clang/Lex/Preprocessor.h>
#include <clang/Tooling/CompilationDatabase.h>
#include <clang/Tooling/JSONCompilationDatabase.h>
#include <clang/Tooling/Tooling.h>
#include <clang/Tooling/Syntax/Tokens.h>
#include <llvm/ADT/SmallString.h>
#if __has_include(<clang/UnifiedSymbolResolution/USRGeneration.h>)
#include <clang/UnifiedSymbolResolution/USRGeneration.h>
#else
#include <clang/Index/USRGeneration.h>
#endif
#endif

namespace dryc {
namespace {

std::size_t span_lines(const CloneLocation &location) {
    if (location.line_end < location.line_begin) return 0;
    return location.line_end - location.line_begin + 1;
}

#ifdef DRYC_HAVE_CLANG

std::string symbol_id_for_decl(const clang::Decl *decl) {
    llvm::SmallString<128> usr;
    if (!decl || clang::index::generateUSRForDecl(decl, usr)) return {};
    return stable_fingerprint(std::string_view(usr.data(), usr.size()));
}

std::string compilation_database_identity(
    const clang::tooling::CompilationDatabase &database) {
    std::vector<std::string> commands;
    for (const auto &command : database.getAllCompileCommands()) {
        std::vector<std::string> parts{
            "compile-command-v1", command.Directory, command.Filename, command.Output};
        parts.insert(parts.end(), command.CommandLine.begin(), command.CommandLine.end());
        commands.push_back(stable_fingerprint(parts));
    }
    std::sort(commands.begin(), commands.end());
    std::vector<std::string> identity{"dryc-compilation-database-v1"};
    identity.insert(identity.end(), commands.begin(), commands.end());
    return stable_fingerprint(identity);
}


std::string compile_command_identity_for_file(
    const clang::tooling::CompilationDatabase &database,
    const std::string &file) {
    std::vector<std::string> commands;
    for (const auto &command : database.getCompileCommands(file)) {
        std::vector<std::string> parts{
            "dryc-tu-command-v1", command.Directory, command.Filename, command.Output};
        parts.insert(parts.end(), command.CommandLine.begin(), command.CommandLine.end());
        commands.push_back(stable_fingerprint(parts));
    }
    std::sort(commands.begin(), commands.end());
    if (commands.empty()) commands.push_back("no-authoritative-command");
    return stable_fingerprint(commands);
}

std::string semantic_shard_key(const SourceFile &file,
                               std::string_view command_identity,
                               std::string_view toolchain_identity) {
    return stable_fingerprint(std::vector<std::string>{
        "dryc-semantic-shard-v5",
        file.path.lexically_normal().string(),
        file.content_fingerprint,
        std::string(command_identity),
        std::string(toolchain_identity),
    });
}

std::string dependency_content_identity(const std::filesystem::path &path,
                                        bool system) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec) || ec) return "missing";
    if (!system) {
        try {
            return file_fingerprint(path);
        } catch (const std::exception &) {
            return "unreadable";
        }
    }

    // System headers are already coupled to the Clang toolchain identity. A
    // size/mtime identity avoids re-hashing the complete system SDK on every
    // dryc scan while still invalidating normal package/toolchain updates.
    const auto size = std::filesystem::file_size(path, ec);
    if (ec) return "unreadable";
    const auto modified = std::filesystem::last_write_time(path, ec);
    if (ec) return "unreadable";
    return stable_fingerprint(std::vector<std::string>{
        "system-dependency-v1",
        path.lexically_normal().string(),
        std::to_string(size),
        std::to_string(modified.time_since_epoch().count()),
    });
}

bool semantic_dependencies_current(const SemanticIndex &shard) {
    for (const auto &edge : shard.dependency_edges) {
        if (dependency_content_identity(edge.dependency, edge.system) != edge.content_identity) {
            return false;
        }
    }
    return true;
}

std::filesystem::path normalized_absolute_path(const std::filesystem::path &path) {
    std::error_code ec;
    auto value = std::filesystem::weakly_canonical(path, ec);
    if (!ec) return value.lexically_normal();
    ec.clear();
    value = std::filesystem::absolute(path, ec);
    return ec ? path.lexically_normal() : value.lexically_normal();
}

bool path_within(const std::filesystem::path &path, const std::filesystem::path &root) {
    const auto normalized_path = normalized_absolute_path(path);
    const auto normalized_root = normalized_absolute_path(root);
    auto p = normalized_path.begin();
    auto r = normalized_root.begin();
    for (; r != normalized_root.end(); ++r, ++p) {
        if (p == normalized_path.end() || *p != *r) return false;
    }
    return true;
}

#if defined(DRYC_HAVE_CLANG_DEPENDENCY_SCANNER)
bool dependency_preflight_matches(clang_compat::DependencyPreflight &preflight,
                                  const clang::tooling::CompilationDatabase &database,
                                  const std::filesystem::path &root,
                                  const std::filesystem::path &source,
                                  const SemanticIndex &shard,
                                  bool &scan_failed) {
    const auto current = preflight.project_dependencies(database, source, root);
    if (!current) {
        scan_failed = true;
        return false;
    }
    std::set<std::string> recorded;
    for (const auto &edge : shard.dependency_edges) {
        if (!path_within(edge.dependency, root)) continue;
        recorded.insert(normalized_absolute_path(edge.dependency).string());
    }
    return *current == recorded;
}
#endif

void merge_semantic_shard(SemanticIndex &target, SemanticIndex &&shard) {
    target.macro_expansions += shard.macro_expansions;
    target.native_clone_groups += shard.native_clone_groups;
    target.native_clone_bodies_considered += shard.native_clone_bodies_considered;
    target.functions.insert(target.functions.end(),
        std::make_move_iterator(shard.functions.begin()),
        std::make_move_iterator(shard.functions.end()));
    target.parameter_flow.insert(target.parameter_flow.end(),
        std::make_move_iterator(shard.parameter_flow.begin()),
        std::make_move_iterator(shard.parameter_flow.end()));
    target.call_edges.insert(target.call_edges.end(),
        std::make_move_iterator(shard.call_edges.begin()),
        std::make_move_iterator(shard.call_edges.end()));
    target.dependency_edges.insert(target.dependency_edges.end(),
        std::make_move_iterator(shard.dependency_edges.begin()),
        std::make_move_iterator(shard.dependency_edges.end()));
    target.token_provenance.insert(target.token_provenance.end(),
        std::make_move_iterator(shard.token_provenance.begin()),
        std::make_move_iterator(shard.token_provenance.end()));
    target.native_clones.insert(target.native_clones.end(),
        std::make_move_iterator(shard.native_clones.begin()),
        std::make_move_iterator(shard.native_clones.end()));
}

void save_semantic_shard(const std::filesystem::path &path,
                         const SemanticIndex &shard) {
    std::filesystem::create_directories(path.parent_path());
    auto temporary = path; temporary += ".tmp";
    std::ofstream out(temporary, std::ios::trunc);
    if (!out) return;
    out << "DRYC_SEMANTIC_SHARD_V4\n";
    out << "meta " << shard.macro_expansions << ' ' << shard.native_clone_groups << '\n';
    for (const auto &fact : shard.functions) {
        out << "F " << std::quoted(fact.name) << ' ' << std::quoted(fact.symbol_id) << ' '
            << std::quoted(fact.canonical_type) << ' ' << std::quoted(fact.location.path.string()) << ' '
            << fact.location.line_begin << ' ' << fact.location.line_end << ' '
            << std::quoted(fact.fingerprint) << ' ' << std::quoted(fact.ast_fingerprint) << ' '
            << std::quoted(fact.cfg_fingerprint) << ' ' << std::quoted(fact.call_fingerprint) << ' '
            << std::quoted(fact.effect_fingerprint) << ' ' << fact.statement_nodes << ' '
            << fact.cfg_blocks << ' ' << fact.cfg_edges << ' ' << fact.cyclomatic_complexity << ' '
            << fact.call_sites << ' ' << fact.assignments << ' ' << fact.global_refs << ' '
            << fact.macro_nodes << ' ' << fact.touches_macro << ' ' << fact.uses_indirect_call << ' '
            << fact.volatile_access << '\n';
    }
    for (const auto &flow : shard.parameter_flow) {
        out << "P " << std::quoted(flow.function_symbol) << ' ' << std::quoted(flow.function_name) << ' '
            << std::quoted(flow.parameter_name) << ' ' << std::quoted(flow.canonical_type) << ' '
            << flow.pointer_like << ' ' << flow.whole_pointee_overwritten_on_all_paths << ' '
            << flow.read_before_whole_pointee_overwrite << ' ' << flow.escape_observed << ' '
            << flow.model_complete << ' ' << std::quoted(flow.model_completeness) << ' '
            << flow.model_incompleteness_reasons.size();
        for (const auto &reason : flow.model_incompleteness_reasons) out << ' ' << std::quoted(reason);
        out << '\n';
    }
    for (const auto &edge : shard.call_edges) {
        out << "C " << std::quoted(edge.caller_symbol) << ' ' << std::quoted(edge.caller_name) << ' '
            << std::quoted(edge.callee_symbol) << ' ' << std::quoted(edge.callee_name) << '\n';
    }
    for (const auto &edge : shard.dependency_edges) {
        out << "D " << std::quoted(edge.translation_unit.string()) << ' '
            << std::quoted(edge.dependency.string()) << ' '
            << std::quoted(edge.content_identity) << ' ' << edge.system << '\n';
    }
    for (const auto &fact : shard.token_provenance) {
        out << "T " << std::quoted(fact.path.string()) << ' ' << fact.spelled_tokens << ' '
            << fact.expanded_tokens << ' ' << fact.macro_expansions << ' '
            << std::quoted(fact.spelled_fingerprint) << ' ' << std::quoted(fact.expanded_fingerprint)
            << ' ' << std::quoted(fact.expansion_map_fingerprint) << '\n';
    }
    for (const auto &clone : shard.native_clones) {
        out << "N " << clone.lines << ' ' << clone.estimated_removable_lines << ' '
            << std::setprecision(17) << clone.confidence << ' ' << std::quoted(clone.fingerprint) << ' '
            << clone.locations.size() << ' ' << (!clone.risk_flags.empty()) << '\n';
        for (const auto &location : clone.locations) {
            out << "L " << std::quoted(location.path.string()) << ' '
                << location.line_begin << ' ' << location.line_end << '\n';
        }
    }
    out.close();
    if (!out) {
        std::error_code ec;
        std::filesystem::remove(temporary, ec);
        return;
    }
    std::error_code ec;
    std::filesystem::rename(temporary, path, ec);
    if (ec) {
        std::filesystem::remove(path, ec);
        ec.clear();
        std::filesystem::rename(temporary, path, ec);
    }
}

bool load_semantic_shard(const std::filesystem::path &path, SemanticIndex &shard) {
    std::ifstream in(path);
    if (!in) return false;
    std::string magic;
    std::getline(in, magic);
    const bool shard_v4 = magic == "DRYC_SEMANTIC_SHARD_V4";
    const bool shard_v3 = magic == "DRYC_SEMANTIC_SHARD_V3";
    if (!shard_v4 && !shard_v3) return false;

    CloneCluster *active_clone = nullptr;
    std::size_t locations_left = 0;
    std::string record;
    while (in >> record) {
        if (record == "meta") {
            in >> shard.macro_expansions >> shard.native_clone_groups;
        } else if (record == "F") {
            FunctionFact fact;
            std::string path_text;
            in >> std::quoted(fact.name) >> std::quoted(fact.symbol_id)
               >> std::quoted(fact.canonical_type) >> std::quoted(path_text)
               >> fact.location.line_begin >> fact.location.line_end
               >> std::quoted(fact.fingerprint) >> std::quoted(fact.ast_fingerprint)
               >> std::quoted(fact.cfg_fingerprint) >> std::quoted(fact.call_fingerprint)
               >> std::quoted(fact.effect_fingerprint) >> fact.statement_nodes
               >> fact.cfg_blocks >> fact.cfg_edges >> fact.cyclomatic_complexity
               >> fact.call_sites >> fact.assignments >> fact.global_refs >> fact.macro_nodes
               >> fact.touches_macro >> fact.uses_indirect_call >> fact.volatile_access;
            fact.location.path = path_text;
            shard.functions.push_back(std::move(fact));
        } else if (record == "P") {
            ParameterFlowFact flow;
            in >> std::quoted(flow.function_symbol) >> std::quoted(flow.function_name)
               >> std::quoted(flow.parameter_name) >> std::quoted(flow.canonical_type)
               >> flow.pointer_like >> flow.whole_pointee_overwritten_on_all_paths
               >> flow.read_before_whole_pointee_overwrite >> flow.escape_observed
               >> flow.model_complete;
            if (shard_v4) {
                std::size_t reason_count = 0;
                in >> std::quoted(flow.model_completeness) >> reason_count;
                if (reason_count > 128) return false;
                for (std::size_t i = 0; i < reason_count; ++i) {
                    std::string reason; in >> std::quoted(reason);
                    flow.model_incompleteness_reasons.push_back(std::move(reason));
                }
            } else {
                flow.model_completeness = !flow.pointer_like ? "not-applicable" :
                    (flow.model_complete ? "complete" : "partial-unmodeled-operations");
                if (flow.pointer_like && !flow.model_complete)
                    flow.model_incompleteness_reasons.push_back("unmodeled-operations");
            }
            shard.parameter_flow.push_back(std::move(flow));
        } else if (record == "C") {
            CallEdge edge;
            in >> std::quoted(edge.caller_symbol) >> std::quoted(edge.caller_name)
               >> std::quoted(edge.callee_symbol) >> std::quoted(edge.callee_name);
            shard.call_edges.push_back(std::move(edge));
        } else if (record == "D") {
            DependencyEdge edge;
            std::string translation_unit;
            std::string dependency;
            in >> std::quoted(translation_unit) >> std::quoted(dependency)
               >> std::quoted(edge.content_identity) >> edge.system;
            edge.translation_unit = translation_unit;
            edge.dependency = dependency;
            shard.dependency_edges.push_back(std::move(edge));
        } else if (record == "T") {
            TokenProvenanceFact fact;
            std::string path_text;
            in >> std::quoted(path_text) >> fact.spelled_tokens >> fact.expanded_tokens
               >> fact.macro_expansions >> std::quoted(fact.spelled_fingerprint)
               >> std::quoted(fact.expanded_fingerprint) >> std::quoted(fact.expansion_map_fingerprint);
            fact.path = path_text;
            shard.token_provenance.push_back(std::move(fact));
        } else if (record == "N") {
            CloneCluster clone;
            std::size_t location_count = 0;
            bool macro_risk = false;
            in >> clone.lines >> clone.estimated_removable_lines >> clone.confidence
               >> std::quoted(clone.fingerprint) >> location_count >> macro_risk;
            clone.kind = CloneKind::clang_type2;
            clone.evidence_kinds = {CloneKind::clang_type2};
            clone.concept_label = "Clang verified Type-II statement clone";
            clone.signals = {"clang-type2-hash", "clang-type2-verify", "variable-pattern"};
            if (macro_risk) clone.risk_flags.push_back("macro-boundary");
            shard.native_clones.push_back(std::move(clone));
            active_clone = &shard.native_clones.back();
            locations_left = location_count;
        } else if (record == "L") {
            if (!active_clone || locations_left == 0) return false;
            CloneLocation location;
            std::string path_text;
            in >> std::quoted(path_text) >> location.line_begin >> location.line_end;
            location.path = path_text;
            active_clone->locations.push_back(std::move(location));
            --locations_left;
            if (locations_left == 0) active_clone = nullptr;
        } else {
            return false;
        }
        if (!in) return false;
    }
    return locations_left == 0;
}

class FingerprintVisitor final : public clang::RecursiveASTVisitor<FingerprintVisitor> {
public:
    bool VisitStmt(clang::Stmt *stmt) {
        if (!stmt) return true;
        append_ast(stmt->getStmtClassName());
        if (stmt->getBeginLoc().isMacroID() || stmt->getEndLoc().isMacroID()) {
            ++macro_nodes_;
        }
        if (const auto *expr = llvm::dyn_cast<clang::Expr>(stmt)) {
            append_ast(expr->getType().getCanonicalType().getAsString());
            if (expr->getType().isVolatileQualified()) volatile_access_ = true;
        }
        return true;
    }

    bool VisitBinaryOperator(clang::BinaryOperator *op) {
        append_ast(clang::BinaryOperator::getOpcodeStr(op->getOpcode()).str());
        if (op->isAssignmentOp() || op->isCompoundAssignmentOp()) ++assignments_;
        return true;
    }

    bool VisitUnaryOperator(clang::UnaryOperator *op) {
        append_ast(clang::UnaryOperator::getOpcodeStr(op->getOpcode()).str());
        if (op->isIncrementDecrementOp()) ++assignments_;
        return true;
    }

    bool VisitIntegerLiteral(clang::IntegerLiteral *) {
        append_ast("$integer");
        return true;
    }

    bool VisitFloatingLiteral(clang::FloatingLiteral *) {
        append_ast("$float");
        return true;
    }

    bool VisitStringLiteral(clang::StringLiteral *) {
        append_ast("$string");
        return true;
    }

    bool VisitCharacterLiteral(clang::CharacterLiteral *) {
        append_ast("$char");
        return true;
    }

    bool VisitDeclRefExpr(clang::DeclRefExpr *expr) {
        const clang::ValueDecl *decl = expr->getDecl();
        if (llvm::isa<clang::ParmVarDecl>(decl) ||
            (llvm::isa<clang::VarDecl>(decl) &&
             llvm::cast<clang::VarDecl>(decl)->isLocalVarDecl())) {
            auto [it, inserted] = local_ids_.emplace(decl, local_ids_.size());
            (void)inserted;
            append_ast("$local" + std::to_string(it->second));
        } else if (const auto *var = llvm::dyn_cast_or_null<clang::VarDecl>(decl)) {
            ++global_refs_;
            append_ast("$global:" + var->getQualifiedNameAsString());
        } else if (decl) {
            append_ast("$ref:" + decl->getQualifiedNameAsString());
        }
        return true;
    }

    bool VisitMemberExpr(clang::MemberExpr *expr) {
        if (const auto *member = expr->getMemberDecl()) {
            append_ast("$member:" + member->getNameAsString());
        }
        return true;
    }

    bool VisitVarDecl(clang::VarDecl *decl) {
        if (!decl->isLocalVarDecl()) return true;
        auto [it, inserted] = local_ids_.emplace(decl, local_ids_.size());
        (void)inserted;
        append_ast("$decl" + std::to_string(it->second));
        append_ast(decl->getType().getCanonicalType().getAsString());
        return true;
    }

    bool VisitCallExpr(clang::CallExpr *expr) {
        ++call_sites_;
        if (const auto *callee = expr->getDirectCallee()) {
            const std::string name = callee->getQualifiedNameAsString();
            call_pattern_ += name;
            direct_callees_.emplace_back(symbol_id_for_decl(callee), name);
        } else {
            call_pattern_ += "$indirect";
            indirect_call_ = true;
        }
        call_pattern_.push_back('\x1f');
        return true;
    }

    [[nodiscard]] const std::string &ast() const { return ast_; }
    [[nodiscard]] const std::string &calls() const { return call_pattern_; }
    [[nodiscard]] const std::vector<std::pair<std::string, std::string>> &direct_callees() const {
        return direct_callees_;
    }
    [[nodiscard]] std::size_t nodes() const { return nodes_; }
    [[nodiscard]] std::size_t call_sites() const { return call_sites_; }
    [[nodiscard]] std::size_t assignments() const { return assignments_; }
    [[nodiscard]] std::size_t global_refs() const { return global_refs_; }
    [[nodiscard]] std::size_t macro_nodes() const { return macro_nodes_; }
    [[nodiscard]] bool volatile_access() const { return volatile_access_; }
    [[nodiscard]] bool indirect_call() const { return indirect_call_; }

    [[nodiscard]] std::string effects() const {
        std::ostringstream out;
        out << "assign=" << assignments_
            << ";global=" << global_refs_
            << ";calls=" << call_sites_
            << ";indirect=" << (indirect_call_ ? 1 : 0)
            << ";volatile=" << (volatile_access_ ? 1 : 0)
            << ";macro=" << macro_nodes_;
        return out.str();
    }

private:
    std::unordered_map<const clang::ValueDecl *, std::size_t> local_ids_;
    std::string ast_;
    std::string call_pattern_;
    std::vector<std::pair<std::string, std::string>> direct_callees_;
    std::size_t nodes_{};
    std::size_t call_sites_{};
    std::size_t assignments_{};
    std::size_t global_refs_{};
    std::size_t macro_nodes_{};
    bool volatile_access_{};
    bool indirect_call_{};

    void append_ast(const std::string &value) {
        ast_ += value;
        ast_.push_back('\x1f');
        ++nodes_;
    }
};

std::unique_ptr<clang::CFG> build_cfg(const clang::FunctionDecl *decl,
                                      clang::ASTContext &context) {
    clang::CFG::BuildOptions options;
    return clang::CFG::buildCFG(decl, decl->getBody(), &context, options);
}

std::string cfg_fingerprint(const clang::CFG &cfg,
                            std::size_t &block_count,
                            std::size_t &edge_count,
                            std::size_t &cyclomatic) {
    block_count = cfg.size();
    std::ostringstream shape;
    shape << "blocks=" << block_count << ';';
    for (const clang::CFGBlock *block : cfg) {
        if (!block) continue;
        const auto successors = static_cast<std::size_t>(block->succ_size());
        edge_count += successors;
        shape << "b(" << block->size() << ',' << successors << ")";
    }
    if (block_count > 0 && edge_count + 2 >= block_count) {
        cyclomatic = edge_count - block_count + 2;
    }
    return stable_fingerprint(shape.str());
}

const clang::Expr *ignore_expr(const clang::Expr *expr) {
    return expr ? expr->IgnoreParenImpCasts() : nullptr;
}

bool direct_param_ref(const clang::Expr *expr, const clang::ParmVarDecl *parameter) {
    const auto *ref = llvm::dyn_cast_or_null<clang::DeclRefExpr>(ignore_expr(expr));
    return ref && ref->getDecl() == parameter;
}

bool whole_pointee_lvalue(const clang::Expr *expr,
                          const clang::ParmVarDecl *parameter) {
    expr = ignore_expr(expr);
    const auto *unary = llvm::dyn_cast_or_null<clang::UnaryOperator>(expr);
    return unary && unary->getOpcode() == clang::UO_Deref &&
           direct_param_ref(unary->getSubExpr(), parameter);
}

bool pointee_lvalue(const clang::Expr *expr, const clang::ParmVarDecl *parameter) {
    expr = ignore_expr(expr);
    if (!expr) return false;
    if (whole_pointee_lvalue(expr, parameter)) return true;
    if (const auto *subscript = llvm::dyn_cast<clang::ArraySubscriptExpr>(expr)) {
        return direct_param_ref(subscript->getBase(), parameter);
    }
    if (const auto *member = llvm::dyn_cast<clang::MemberExpr>(expr)) {
        if (member->isArrow() && direct_param_ref(member->getBase(), parameter)) return true;
        return pointee_lvalue(member->getBase(), parameter);
    }
    return false;
}

class ParameterEventVisitor final : public clang::RecursiveASTVisitor<ParameterEventVisitor> {
public:
    using Base = clang::RecursiveASTVisitor<ParameterEventVisitor>;
    using DataRecursionQueue = Base::DataRecursionQueue;

    explicit ParameterEventVisitor(const clang::ParmVarDecl *parameter)
        : parameter_(parameter) {}

    bool TraverseBinaryOperator(clang::BinaryOperator *op, DataRecursionQueue *queue = nullptr) {
        if (!op) return true;
        if (op->isAssignmentOp() && pointee_lvalue(op->getLHS(), parameter_)) {
            if (op->isCompoundAssignmentOp()) pointee_read_ = true;
            Base::TraverseStmt(op->getRHS(), queue);
            if (whole_pointee_lvalue(op->getLHS(), parameter_)) whole_write_ = true;
            return true;
        }
        if (op->isAssignmentOp() && direct_param_ref(op->getRHS(), parameter_)) {
            escape_observed_ = true;
            Base::TraverseStmt(op->getLHS(), queue);
            return true;
        }
        const bool lhs_parameter = direct_param_ref(op->getLHS(), parameter_);
        const bool rhs_parameter = direct_param_ref(op->getRHS(), parameter_);
        if ((lhs_parameter || rhs_parameter) && op->isComparisonOp()) {
            if (!lhs_parameter) Base::TraverseStmt(op->getLHS(), queue);
            if (!rhs_parameter) Base::TraverseStmt(op->getRHS(), queue);
            return true; // pointer identity/null comparison does not inspect the pointee
        }
        if (lhs_parameter || rhs_parameter) {
            const auto opcode = op->getOpcode();
            if (opcode == clang::BO_LAnd || opcode == clang::BO_LOr) {
                if (!lhs_parameter) Base::TraverseStmt(op->getLHS(), queue);
                if (!rhs_parameter) Base::TraverseStmt(op->getRHS(), queue);
                return true; // modeled pointer truthiness in a logical operator
            }
            const bool pointer_arithmetic = opcode == clang::BO_Add || opcode == clang::BO_Sub ||
                                            opcode == clang::BO_AddAssign || opcode == clang::BO_SubAssign;
            mark_incomplete(pointer_arithmetic ? "pointer-arithmetic" :
                                                "unmodeled-direct-parameter-use");
            if (!lhs_parameter) Base::TraverseStmt(op->getLHS(), queue);
            if (!rhs_parameter) Base::TraverseStmt(op->getRHS(), queue);
            return true;
        }
        return Base::TraverseBinaryOperator(op, queue);
    }

    bool TraverseUnaryOperator(clang::UnaryOperator *op, DataRecursionQueue *queue = nullptr) {
        if (op && op->getOpcode() == clang::UO_Deref &&
            direct_param_ref(op->getSubExpr(), parameter_)) {
            pointee_read_ = true;
            return true;
        }
        if (op && op->getOpcode() == clang::UO_LNot && direct_param_ref(op->getSubExpr(), parameter_)) {
            return true; // modeled pointer truthiness
        }
        if (op && op->getOpcode() == clang::UO_AddrOf && direct_param_ref(op->getSubExpr(), parameter_)) {
            mark_incomplete("parameter-address-taken");
            return true;
        }
        if (op && (op->getOpcode() == clang::UO_PreInc || op->getOpcode() == clang::UO_PreDec ||
                   op->getOpcode() == clang::UO_PostInc || op->getOpcode() == clang::UO_PostDec) &&
            direct_param_ref(op->getSubExpr(), parameter_)) {
            mark_incomplete("pointer-arithmetic");
            return true;
        }
        return Base::TraverseUnaryOperator(op, queue);
    }

    bool TraverseArraySubscriptExpr(clang::ArraySubscriptExpr *expr, DataRecursionQueue *queue = nullptr) {
        if (expr && direct_param_ref(expr->getBase(), parameter_)) {
            pointee_read_ = true;
            Base::TraverseStmt(expr->getIdx(), queue);
            return true;
        }
        return Base::TraverseArraySubscriptExpr(expr, queue);
    }

    bool TraverseMemberExpr(clang::MemberExpr *expr, DataRecursionQueue *queue = nullptr) {
        if (expr && expr->isArrow() && direct_param_ref(expr->getBase(), parameter_)) {
            pointee_read_ = true;
            return true;
        }
        return Base::TraverseMemberExpr(expr, queue);
    }

    bool TraverseCallExpr(clang::CallExpr *expr, DataRecursionQueue *queue = nullptr) {
        if (!expr) return true;
        Base::TraverseStmt(expr->getCallee(), queue);
        for (clang::Expr *argument : expr->arguments()) {
            if (direct_param_ref(argument, parameter_)) {
                escape_observed_ = true;
            } else {
                Base::TraverseStmt(argument, queue);
            }
        }
        return true;
    }

    bool TraverseReturnStmt(clang::ReturnStmt *stmt, DataRecursionQueue *queue = nullptr) {
        if (!stmt) return true;
        if (direct_param_ref(stmt->getRetValue(), parameter_)) {
            escape_observed_ = true;
            return true;
        }
        return Base::TraverseReturnStmt(stmt, queue);
    }

    bool VisitDeclRefExpr(clang::DeclRefExpr *expr) {
        if (expr && expr->getDecl() == parameter_) {
            // A direct parameter use reached the generic visitor instead of a
            // modeled dereference/member/subscript/escape form.  Treat it as
            // worst-case and mark the model incomplete rather than proving a
            // negative fact from syntax we did not classify.
            mark_incomplete("unmodeled-direct-parameter-use");
        }
        return true;
    }

    [[nodiscard]] bool pointee_read() const { return pointee_read_; }
    [[nodiscard]] bool whole_write() const { return whole_write_; }
    [[nodiscard]] bool escape_observed() const { return escape_observed_; }
    [[nodiscard]] bool model_complete() const { return model_complete_; }
    [[nodiscard]] const std::set<std::string> &incompleteness_reasons() const { return incompleteness_reasons_; }

private:
    void mark_incomplete(std::string reason) {
        pointee_read_ = true;
        escape_observed_ = true;
        model_complete_ = false;
        incompleteness_reasons_.insert(std::move(reason));
    }

    const clang::ParmVarDecl *parameter_;
    bool pointee_read_{};
    bool whole_write_{};
    bool escape_observed_{};
    bool model_complete_{true};
    std::set<std::string> incompleteness_reasons_;
};

struct FlowState {
    bool definitely_whole_written{true};
    bool read_before_whole_write{};
    bool escape_observed{};
    bool model_complete{true};
    std::set<std::string> incompleteness_reasons;

    friend bool operator==(const FlowState &, const FlowState &) = default;
};

ParameterFlowFact parameter_flow_fact(const clang::FunctionDecl *decl,
                                      const clang::ParmVarDecl *parameter,
                                      const clang::CFG &cfg,
                                      const std::string &function_symbol) {
    ParameterFlowFact fact;
    fact.function_symbol = function_symbol;
    fact.function_name = decl->getQualifiedNameAsString();
    fact.parameter_name = parameter->getNameAsString();
    fact.canonical_type = parameter->getType().getCanonicalType().getAsString();
    fact.pointer_like = parameter->getType()->isPointerType();
    if (!fact.pointer_like) {
        fact.model_completeness = "not-applicable";
        return fact;
    }

    const std::size_t count = cfg.getNumBlockIDs();
    std::vector<FlowState> out(count);
    bool changed = true;
    std::size_t iterations = 0;
    while (changed && ++iterations <= count * 4 + 4) {
        changed = false;
        for (const clang::CFGBlock *block : cfg) {
            if (!block) continue;
            FlowState in;
            const bool entry = block == &cfg.getEntry();
            bool has_predecessor = false;
            if (entry) {
                in.definitely_whole_written = false;
            } else {
                in.definitely_whole_written = true;
                for (const auto predecessor : block->preds()) {
                    const clang::CFGBlock *pred = predecessor.getReachableBlock();
                    if (!pred) continue;
                    has_predecessor = true;
                    const auto &pred_state = out[pred->getBlockID()];
                    in.definitely_whole_written =
                        in.definitely_whole_written && pred_state.definitely_whole_written;
                    in.read_before_whole_write =
                        in.read_before_whole_write || pred_state.read_before_whole_write;
                    in.escape_observed = in.escape_observed || pred_state.escape_observed;
                    in.model_complete = in.model_complete && pred_state.model_complete;
                    in.incompleteness_reasons.insert(pred_state.incompleteness_reasons.begin(),
                                                     pred_state.incompleteness_reasons.end());
                }
                if (!has_predecessor) {
                    in.definitely_whole_written = false;
                    in.model_complete = false;
                    in.incompleteness_reasons.insert("cfg-predecessor-gap");
                }
            }

            FlowState state = in;
            for (const auto &element : *block) {
                const auto statement = element.getAs<clang::CFGStmt>();
                if (!statement) continue;
                ParameterEventVisitor events(parameter);
                events.TraverseStmt(const_cast<clang::Stmt *>(statement->getStmt()));
                if (events.pointee_read() && !state.definitely_whole_written) {
                    state.read_before_whole_write = true;
                }
                if (events.escape_observed()) state.escape_observed = true;
                if (!events.model_complete()) {
                    state.model_complete = false;
                    state.incompleteness_reasons.insert(events.incompleteness_reasons().begin(),
                                                        events.incompleteness_reasons().end());
                }
                if (events.whole_write()) state.definitely_whole_written = true;
            }
            const auto id = block->getBlockID();
            if (!(out[id] == state)) {
                out[id] = state;
                changed = true;
            }
        }
    }

    const bool converged = !changed;
    const auto &exit = out[cfg.getExit().getBlockID()];
    fact.whole_pointee_overwritten_on_all_paths = exit.definitely_whole_written;
    fact.read_before_whole_pointee_overwrite = exit.read_before_whole_write;
    fact.escape_observed = exit.escape_observed;
    fact.model_complete = exit.model_complete && converged;
    std::set<std::string> reasons = exit.incompleteness_reasons;
    if (!converged) reasons.insert("fixed-point-limit");
    fact.model_incompleteness_reasons.assign(reasons.begin(), reasons.end());
    if (reasons.empty()) fact.model_completeness = "complete";
    else if (reasons.size() == 1) fact.model_completeness = "partial-" + *reasons.begin();
    else fact.model_completeness = "partial-multiple-unsupported-operations";
    return fact;
}

std::optional<CloneLocation> location_for_sequence(const clang::StmtSequence &sequence) {
    if (sequence.empty()) return std::nullopt;
    clang::ASTContext &context = sequence.getASTContext();
    clang::SourceManager &source = context.getSourceManager();
    const clang::SourceLocation begin = source.getSpellingLoc(sequence.getBeginLoc());
    const clang::SourceLocation end = source.getSpellingLoc(sequence.getEndLoc());
    if (begin.isInvalid() || end.isInvalid() || source.isInSystemHeader(begin)) return std::nullopt;
    const auto entry = source.getFileEntryRefForID(source.getFileID(begin));
    if (!entry) return std::nullopt;

    CloneLocation location;
    location.path = std::string(entry->getName());
    location.line_begin = source.getSpellingLineNumber(begin);
    location.line_end = source.getSpellingLineNumber(end);
    return location;
}

std::string sequence_fingerprint(const clang::StmtSequence &sequence) {
    FingerprintVisitor visitor;
    for (auto it = sequence.begin(); it != sequence.end(); ++it) {
        visitor.TraverseStmt(const_cast<clang::Stmt *>(*it));
    }
    return visitor.ast();
}

std::string token_range_fingerprint(llvm::ArrayRef<clang::syntax::Token> tokens,
                                    const clang::SourceManager &source,
                                    std::string_view domain) {
    std::vector<std::string> parts;
    parts.reserve(tokens.size() + 1);
    parts.emplace_back(domain);
    for (const auto &token : tokens) {
        std::string item = std::to_string(static_cast<unsigned>(token.kind()));
        item.push_back(':');
        item += token.text(source).str();
        parts.push_back(std::move(item));
    }
    return stable_fingerprint(parts);
}

TokenProvenanceFact provenance_from_tokens(clang::syntax::TokenBuffer &buffer,
                                           const clang::SourceManager &source) {
    TokenProvenanceFact fact;
    const clang::FileID main = source.getMainFileID();
    if (const auto entry = source.getFileEntryRefForID(main)) {
        fact.path = std::string(entry->getName());
    }

    const auto spelled = buffer.spelledTokens(main);
    const auto expanded = buffer.expandedTokens();
    fact.spelled_tokens = spelled.size();
    fact.expanded_tokens = expanded.size();
    fact.spelled_fingerprint = token_range_fingerprint(spelled, source, "spelled-v1");
    fact.expanded_fingerprint = token_range_fingerprint(expanded, source, "expanded-v1");

    const auto macros = buffer.macroExpansions(main);
    fact.macro_expansions = macros.size();
    std::vector<std::string> mappings{"macro-map-v1"};
    mappings.reserve(macros.size() + 1);
    for (const auto *macro : macros) {
        if (!macro) continue;
        std::vector<std::string> expansion_parts{
            "macro",
            macro->text(source).str(),
        };
        if (const auto expansion = buffer.expansionStartingAt(macro)) {
            expansion_parts.push_back(token_range_fingerprint(
                expansion->Spelled, source, "macro-spelled-v1"));
            expansion_parts.push_back(token_range_fingerprint(
                expansion->Expanded, source, "macro-expanded-v1"));
        }
        mappings.push_back(stable_fingerprint(expansion_parts));
    }
    fact.expansion_map_fingerprint = stable_fingerprint(mappings);
    return fact;
}

class MacroTracker final : public clang::PPCallbacks {
public:
    MacroTracker(clang::SourceManager &source, SemanticIndex &index)
        : source_(source), index_(index) {}

    void MacroExpands(const clang::Token &,
                      const clang::MacroDefinition &,
                      clang::SourceRange range,
                      const clang::MacroArgs *) override {
        const clang::SourceLocation expansion = source_.getExpansionLoc(range.getBegin());
        if (expansion.isValid() && !source_.isInSystemHeader(expansion)) {
            ++index_.macro_expansions;
        }
    }

    void InclusionDirective(clang::SourceLocation,
                            const clang::Token &,
                            llvm::StringRef,
                            bool,
                            clang::CharSourceRange,
                            clang::OptionalFileEntryRef file,
                            llvm::StringRef,
                            llvm::StringRef,
                            const clang::Module *,
                            bool,
                            clang::SrcMgr::CharacteristicKind file_type) override {
        if (!file) return;
        const auto main_entry = source_.getFileEntryRefForID(source_.getMainFileID());
        if (!main_entry) return;

        const std::filesystem::path dependency = std::string(file->getName());
        const std::string key = dependency.lexically_normal().string();
        if (!seen_dependencies_.insert(key).second) return;

        DependencyEdge edge;
        edge.translation_unit = std::string(main_entry->getName());
        edge.dependency = dependency;
        edge.system = file_type != clang::SrcMgr::C_User;
        edge.content_identity = dependency_content_identity(edge.dependency, edge.system);
        index_.dependency_edges.push_back(std::move(edge));
    }

private:
    clang::SourceManager &source_;
    SemanticIndex &index_;
    std::set<std::string> seen_dependencies_;
};

class FactVisitor final : public clang::RecursiveASTVisitor<FactVisitor> {
public:
    FactVisitor(clang::ASTContext &context,
                SemanticIndex &index,
                clang::CloneDetector &clone_detector)
        : context_(context), source_(context.getSourceManager()), index_(index),
          clone_detector_(clone_detector) {}

    bool VisitFunctionDecl(clang::FunctionDecl *decl) {
        if (!decl || !decl->hasBody() || !decl->isThisDeclarationADefinition()) return true;

        const clang::SourceLocation begin = decl->getBeginLoc();
        const clang::SourceLocation end = decl->getEndLoc();
        const clang::SourceLocation spelling_begin = source_.getSpellingLoc(begin);
        const clang::SourceLocation spelling_end = source_.getSpellingLoc(end);
        if (spelling_begin.isInvalid() || spelling_end.isInvalid()) return true;
        if (source_.isInSystemHeader(spelling_begin)) return true;

        const auto file_id = source_.getFileID(spelling_begin);
        const auto entry = source_.getFileEntryRefForID(file_id);
        if (!entry) return true;

        FingerprintVisitor fingerprint;
        fingerprint.TraverseStmt(decl->getBody());

        FunctionFact fact;
        fact.name = decl->getQualifiedNameAsString();
        fact.symbol_id = symbol_id_for_decl(decl);
        fact.canonical_type = decl->getType().getCanonicalType().getAsString();
        fact.location.path = std::string(entry->getName());
        fact.location.line_begin = source_.getSpellingLineNumber(spelling_begin);
        fact.location.line_end = source_.getSpellingLineNumber(spelling_end);
        fact.ast_fingerprint = stable_fingerprint(fingerprint.ast());
        fact.call_fingerprint = stable_fingerprint(fingerprint.calls());
        fact.effect_fingerprint = stable_fingerprint(fingerprint.effects());
        auto cfg = build_cfg(decl, context_);
        if (cfg) {
            fact.cfg_fingerprint = cfg_fingerprint(
                *cfg, fact.cfg_blocks, fact.cfg_edges, fact.cyclomatic_complexity);
        }
        fact.statement_nodes = fingerprint.nodes();
        fact.call_sites = fingerprint.call_sites();
        fact.assignments = fingerprint.assignments();
        fact.global_refs = fingerprint.global_refs();
        fact.macro_nodes = fingerprint.macro_nodes();
        fact.touches_macro = fact.macro_nodes > 0 || begin.isMacroID() || end.isMacroID();
        fact.uses_indirect_call = fingerprint.indirect_call();
        fact.volatile_access = fingerprint.volatile_access();

        std::string identity = fact.canonical_type;
        identity.push_back('\x1e');
        identity += fact.ast_fingerprint;
        identity.push_back('\x1e');
        identity += fact.cfg_fingerprint;
        identity.push_back('\x1e');
        identity += fact.call_fingerprint;
        identity.push_back('\x1e');
        identity += fact.effect_fingerprint;
        fact.fingerprint = stable_fingerprint(identity);

        std::set<std::pair<std::string, std::string>> unique_callees;
        for (const auto &callee : fingerprint.direct_callees()) {
            if (!unique_callees.insert(callee).second) continue;
            CallEdge edge;
            edge.caller_symbol = fact.symbol_id;
            edge.caller_name = fact.name;
            edge.callee_symbol = callee.first;
            edge.callee_name = callee.second;
            index_.call_edges.push_back(std::move(edge));
        }

        if (cfg) {
            for (const auto *parameter : decl->parameters()) {
                if (!parameter->getType()->isPointerType()) continue;
                index_.parameter_flow.push_back(
                    parameter_flow_fact(decl, parameter, *cfg, fact.symbol_id));
            }
        }

        index_.functions.push_back(std::move(fact));
        ++index_.native_clone_bodies_considered;
        clone_detector_.analyzeCodeBody(decl);
        return true;
    }

private:
    clang::ASTContext &context_;
    clang::SourceManager &source_;
    SemanticIndex &index_;
    clang::CloneDetector &clone_detector_;
};

void collect_native_clones(clang::CloneDetector &detector, SemanticIndex &index) {
    std::vector<clang::CloneDetector::CloneGroup> groups;
    // Mirror Clang's own CloneChecker pipeline: use the cheap Type-II hash to
    // partition candidates, filter tiny groups early, verify to eliminate hash
    // collisions, keep only maximal clones, then require compatible variable
    // usage patterns.  Type-II is a syntactic clone signal, not a proof that a
    // refactor preserves arbitrary C semantics.
    detector.findClones(
        groups,
        clang::RecursiveCloneTypeIIHashConstraint{},
        clang::MinGroupSizeConstraint{2},
        clang::MinComplexityConstraint{12},
        clang::RecursiveCloneTypeIIVerifyConstraint{},
        clang::OnlyLargestCloneConstraint{});
    clang::CloneDetector::constrainClones(
        groups,
        clang::MatchingVariablePatternConstraint{},
        clang::MinGroupSizeConstraint{2});

    for (const auto &group : groups) {
        if (group.size() < 2) continue;

        CloneCluster cluster;
        cluster.kind = CloneKind::clang_type2;
        cluster.evidence_kinds = {CloneKind::clang_type2};
        cluster.concept_label = "Clang verified Type-II statement clone";
        cluster.confidence = 0.99;
        cluster.signals = {"clang-type2-hash", "clang-type2-verify", "variable-pattern"};

        std::set<std::string> seen;
        std::size_t minimum_lines = 0;
        bool macro = false;
        for (const auto &sequence : group) {
            const auto location = location_for_sequence(sequence);
            if (!location) continue;
            const std::string key = location->path.string() + ':' +
                                    std::to_string(location->line_begin) + ':' +
                                    std::to_string(location->line_end);
            if (!seen.insert(key).second) continue;
            cluster.locations.push_back(*location);
            const std::size_t lines = span_lines(*location);
            minimum_lines = minimum_lines == 0 ? lines : std::min(minimum_lines, lines);
            macro = macro || sequence.getBeginLoc().isMacroID() || sequence.getEndLoc().isMacroID();
            if (cluster.fingerprint.empty()) {
                cluster.fingerprint = stable_fingerprint(
                    std::string("clang-type2\x1f") + sequence_fingerprint(sequence));
            }
        }
        if (cluster.locations.size() < 2 || minimum_lines == 0) continue;
        cluster.lines = minimum_lines;
        cluster.estimated_removable_lines = minimum_lines * (cluster.locations.size() - 1);
        if (macro) {
            cluster.risk_flags.push_back("macro-boundary");
            cluster.confidence = 0.95;
        }
        index.native_clones.push_back(std::move(cluster));
    }
    index.native_clone_groups += index.native_clones.size();
}

class FactConsumer final : public clang::ASTConsumer {
public:
    explicit FactConsumer(SemanticIndex &index) : index_(index) {}

    void HandleTranslationUnit(clang::ASTContext &context) override {
        clang::CloneDetector clone_detector;
        FactVisitor visitor(context, index_, clone_detector);
        visitor.TraverseDecl(context.getTranslationUnitDecl());
        collect_native_clones(clone_detector, index_);
    }

private:
    SemanticIndex &index_;
};

class FactAction final : public clang::ASTFrontendAction {
public:
    explicit FactAction(SemanticIndex &index) : index_(index) {}

    std::unique_ptr<clang::ASTConsumer> CreateASTConsumer(
        clang::CompilerInstance &compiler, llvm::StringRef) override {
        // TokenCollector must be installed before preprocessing starts. It
        // preserves the spelled stream, expanded stream, and their mappings;
        // PPCallbacks below retain the cheap aggregate counter used by older
        // reports.
        token_collector_ = std::make_unique<clang::syntax::TokenCollector>(
            compiler.getPreprocessor());
        compiler.getPreprocessor().addPPCallbacks(
            std::make_unique<MacroTracker>(compiler.getSourceManager(), index_));
        return std::make_unique<FactConsumer>(index_);
    }

    void EndSourceFileAction() override {
        if (token_collector_) {
            auto buffer = std::move(*token_collector_).consume();
            buffer.indexExpandedTokens();
            index_.token_provenance.push_back(provenance_from_tokens(
                buffer, getCompilerInstance().getSourceManager()));
            token_collector_.reset();
        }
        clang::ASTFrontendAction::EndSourceFileAction();
    }

private:
    SemanticIndex &index_;
    std::unique_ptr<clang::syntax::TokenCollector> token_collector_;
};

class FactActionFactory final : public clang::tooling::FrontendActionFactory {
public:
    explicit FactActionFactory(SemanticIndex &index) : index_(index) {}

    std::unique_ptr<clang::FrontendAction> create() override {
        return std::make_unique<FactAction>(index_);
    }

private:
    SemanticIndex &index_;
};

#endif

} // namespace

bool clang_backend_compiled() {
#ifdef DRYC_HAVE_CLANG
    return true;
#else
    return false;
#endif
}

const char *clang_backend_status() {
#ifdef DRYC_HAVE_CLANG
    return "native Clang LibTooling + CloneDetector compiled in";
#else
    return "native Clang LibTooling not found at build time";
#endif
}

bool clang_dependency_scanner_compiled() {
#if defined(DRYC_HAVE_CLANG_DEPENDENCY_SCANNER)
    return true;
#else
    return false;
#endif
}

const char *clang_dependency_scanner_status() {
#if defined(DRYC_HAVE_CLANG_DEPENDENCY_SCANNER)
    if constexpr (std::string_view(clang_compat::dependency_scanner_api_name()) == "options") {
        return "Clang dependency-directives preflight compiled in (options API)";
    }
    return "Clang dependency-directives preflight compiled in (constructor API)";
#elif defined(DRYC_HAVE_CLANG)
    return "native Clang available; dependency-scanning library/API unavailable";
#else
    return "native Clang unavailable";
#endif
}

SemanticIndex build_semantic_index(const std::filesystem::path &root,
                                   const std::filesystem::path &compilation_database,
                                   const std::vector<SourceFile> &files,
                                   const std::filesystem::path &cache_directory) {
    SemanticIndex index;
#ifdef DRYC_HAVE_CLANG
    index.backend = AnalysisBackend::clang_ast;
    index.available = true;
    index.backend_detail = "Clang LibTooling / typed AST + CFG + CloneDetector";
    index.compilation_database = compilation_database;
    index.toolchain_identity = clang::getClangFullVersion();
    std::string error;
    std::unique_ptr<clang::tooling::CompilationDatabase> database;
    if (!compilation_database.empty()) {
        database = clang::tooling::JSONCompilationDatabase::loadFromFile(
            compilation_database.string(), error,
            clang::tooling::JSONCommandLineSyntax::AutoDetect);
        if (!database) {
            index.available = false;
            index.backend_detail = "compile_commands.json rejected: " + error;
            return index;
        }
    } else {
        const auto working_directory = std::filesystem::is_regular_file(root)
            ? root.parent_path() : root;
        database = std::make_unique<clang::tooling::FixedCompilationDatabase>(
            working_directory.string(), std::vector<std::string>{"-std=c17"});
    }
    index.compilation_database_fingerprint = compilation_database_identity(*database);

    std::vector<const SourceFile *> sources;
    for (const auto &file : files) {
        if (file.path.extension() == ".c") sources.push_back(&file);
    }
    index.translation_units = sources.size();
    if (sources.empty()) return index;

    bool diagnostics = false;
#if defined(DRYC_HAVE_CLANG_DEPENDENCY_SCANNER)
    clang_compat::DependencyPreflight dependency_preflight;
#endif
    for (const auto *source : sources) {
        const std::string source_path = source->path.string();
        const std::string command_identity =
            compile_command_identity_for_file(*database, source_path);
        const std::string shard_key = semantic_shard_key(
            *source, command_identity, index.toolchain_identity);
        const auto shard_path = cache_directory.empty()
            ? std::filesystem::path{}
            : cache_directory / (shard_key + ".sem");

        SemanticIndex shard;
        bool reused = false;
        bool shard_current = !shard_path.empty() && load_semantic_shard(shard_path, shard) &&
                             semantic_dependencies_current(shard);
#if defined(DRYC_HAVE_CLANG_DEPENDENCY_SCANNER)
        if (shard_current) {
            ++index.dependency_preflight_scans;
            bool preflight_failed = false;
            if (!dependency_preflight_matches(dependency_preflight, *database, root, source->path,
                                              shard, preflight_failed)) {
                shard_current = false;
                if (preflight_failed) ++index.dependency_preflight_failures;
                else ++index.dependency_preflight_invalidations;
            }
        }
#endif
        if (shard_current) {
            reused = true;
            ++index.semantic_cache_hits;
            ++index.translation_units_reused;
            ++index.native_clone_tus_replayed;
            index.translation_unit_paths_reused.push_back(source->path);
        } else {
            shard = SemanticIndex{};
            ++index.semantic_cache_misses;
            ++index.translation_units_reparsed;
            ++index.native_clone_tus_executed;
            index.translation_unit_paths_reparsed.push_back(source->path);
            clang::tooling::ClangTool tool(*database, std::vector<std::string>{source_path});
            FactActionFactory factory(shard);
            const int result = tool.run(&factory);
            diagnostics = diagnostics || result != 0;
            if (!shard_path.empty()) {
                save_semantic_shard(shard_path, shard);
                ++index.semantic_cache_writes;
            }
        }
        (void)reused;
        merge_semantic_shard(index, std::move(shard));
    }
    if (diagnostics) {
        index.backend_detail += " (some translation units produced diagnostics)";
    }
#else
    (void)root;
    (void)compilation_database;
    (void)files;
    (void)cache_directory;
    index.backend = AnalysisBackend::lexical;
    index.available = false;
    index.backend_detail = clang_backend_status();
#endif
    return index;
}

std::vector<CloneCluster> semantic_clone_clusters(const SemanticIndex &index) {
    std::map<std::string, std::vector<const FunctionFact *>> groups;
    for (const auto &function : index.functions) {
        if (function.ast_fingerprint.empty()) continue;
        groups[function.canonical_type + "\x1f" + function.ast_fingerprint].push_back(&function);
    }

    std::vector<CloneCluster> clusters = index.native_clones;
    for (const auto &[group_key, functions] : groups) {
        if (functions.size() < 2) continue;

        std::vector<const FunctionFact *> distinct;
        std::set<std::string> seen_locations;
        for (const auto *function : functions) {
            const std::string key = function->location.path.string() + ":" +
                                    std::to_string(function->location.line_begin) + ":" +
                                    std::to_string(function->location.line_end);
            if (seen_locations.insert(key).second) distinct.push_back(function);
        }
        if (distinct.size() < 2) continue;

        const auto same_signal = [&](auto member) {
            const std::string &first = distinct.front()->*member;
            return std::all_of(distinct.begin() + 1, distinct.end(),
                [&](const FunctionFact *fact) { return fact->*member == first; });
        };

        CloneCluster cluster;
        cluster.kind = CloneKind::ast_structural;
        cluster.evidence_kinds = {CloneKind::ast_structural};
        cluster.concept_label = "multi-signal typed function structure";
        cluster.preview = distinct.front()->name;
        cluster.fingerprint = stable_fingerprint(std::string("ast-multi\x1f") + group_key);
        cluster.confidence = 0.91;
        cluster.signals.push_back("typed-ast");

        if (same_signal(&FunctionFact::cfg_fingerprint)) {
            cluster.signals.push_back("cfg-shape");
            cluster.confidence += 0.025;
        }
        if (same_signal(&FunctionFact::call_fingerprint)) {
            cluster.signals.push_back("call-pattern");
            cluster.confidence += 0.02;
        }
        if (same_signal(&FunctionFact::effect_fingerprint)) {
            cluster.signals.push_back("effect-pattern");
            cluster.confidence += 0.02;
        }

        cluster.lines = span_lines(distinct.front()->location);
        bool macro = false;
        bool indirect = false;
        bool volatile_access = false;
        for (const auto *function : distinct) {
            cluster.locations.push_back(function->location);
            cluster.semantic_roles.push_back(function->symbol_id.empty()
                ? function->name : function->symbol_id);
            cluster.lines = std::min(cluster.lines, span_lines(function->location));
            macro = macro || function->touches_macro;
            indirect = indirect || function->uses_indirect_call;
            volatile_access = volatile_access || function->volatile_access;
        }
        if (macro) {
            cluster.risk_flags.push_back("macro-boundary");
            cluster.confidence -= 0.05;
        }
        if (indirect) cluster.risk_flags.push_back("indirect-call");
        if (volatile_access) {
            cluster.risk_flags.push_back("volatile-access");
            cluster.confidence -= 0.04;
        }
        cluster.confidence = std::clamp(cluster.confidence, 0.0, 0.99);
        cluster.estimated_removable_lines = cluster.lines * (distinct.size() - 1);
        clusters.push_back(std::move(cluster));
    }


    // Knowledge candidates deliberately sit below Type-II/typed-AST evidence.
    // They identify functions with the same observable structural skeleton
    // (type, CFG, call pattern and coarse effect pattern) even when their ASTs
    // differ. This is a lead for duplicated responsibility, not equivalence.
    std::map<std::string, std::vector<const FunctionFact *>> knowledge_groups;
    for (const auto &function : index.functions) {
        if (function.cfg_fingerprint.empty() || function.effect_fingerprint.empty()) continue;
        if (function.statement_nodes < 8) continue;
        if (function.call_sites == 0 && function.assignments == 0) continue;
        std::string key = function.canonical_type;
        key.push_back('\x1f');
        key += function.cfg_fingerprint;
        key.push_back('\x1f');
        key += function.call_fingerprint;
        key.push_back('\x1f');
        key += function.effect_fingerprint;
        knowledge_groups[key].push_back(&function);
    }

    for (const auto &[group_key, functions] : knowledge_groups) {
        if (functions.size() < 2) continue;
        std::set<std::string> ast_shapes;
        std::set<std::string> seen_locations;
        std::vector<const FunctionFact *> distinct;
        for (const auto *function : functions) {
            ast_shapes.insert(function->ast_fingerprint);
            const std::string location_key = function->location.path.string() + ":" +
                std::to_string(function->location.line_begin) + ":" +
                std::to_string(function->location.line_end);
            if (seen_locations.insert(location_key).second) distinct.push_back(function);
        }
        // If every AST is identical, the stronger structural detector already
        // owns this finding. Knowledge mode is for similar responsibility with
        // meaningfully different syntax.
        if (distinct.size() < 2 || ast_shapes.size() < 2) continue;

        CloneCluster cluster;
        cluster.kind = CloneKind::knowledge_candidate;
        cluster.evidence_kinds = {CloneKind::knowledge_candidate};
        cluster.concept_label = "duplicated-knowledge candidate";
        cluster.preview = distinct.front()->name;
        cluster.fingerprint = stable_fingerprint(std::string("knowledge-v1\x1f") + group_key);
        cluster.signals = {"canonical-type", "cfg-shape", "call-pattern", "effect-pattern"};
        cluster.confidence = 0.78;
        cluster.lines = span_lines(distinct.front()->location);

        bool macro = false;
        bool indirect = false;
        bool volatile_access = false;
        for (const auto *function : distinct) {
            cluster.locations.push_back(function->location);
            cluster.semantic_roles.push_back(function->symbol_id.empty()
                ? function->name : function->symbol_id);
            cluster.lines = std::min(cluster.lines, span_lines(function->location));
            macro = macro || function->touches_macro;
            indirect = indirect || function->uses_indirect_call;
            volatile_access = volatile_access || function->volatile_access;
        }
        if (macro) {
            cluster.risk_flags.push_back("macro-boundary");
            cluster.confidence -= 0.06;
        }
        if (indirect) {
            cluster.risk_flags.push_back("indirect-call");
            cluster.confidence -= 0.04;
        }
        if (volatile_access) {
            cluster.risk_flags.push_back("volatile-access");
            cluster.confidence -= 0.08;
        }
        cluster.confidence = std::clamp(cluster.confidence, 0.0, 0.90);
        cluster.estimated_removable_lines = cluster.lines * (distinct.size() - 1);
        clusters.push_back(std::move(cluster));
    }

    std::sort(clusters.begin(), clusters.end(), [](const CloneCluster &a, const CloneCluster &b) {
        if (a.estimated_removable_lines != b.estimated_removable_lines) {
            return a.estimated_removable_lines > b.estimated_removable_lines;
        }
        return a.confidence > b.confidence;
    });
    return clusters;
}

} // namespace dryc
