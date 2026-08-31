#include "dryc/fingerprint.hpp"
#include "dryc/analyzer.hpp"
#include "dryc/graph.hpp"
#include "dryc/model.hpp"
#include "dryc/semantic.hpp"

#include <algorithm>
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

dryc::SourceFile source_file(const fs::path &path) {
    std::ifstream input(path, std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(input)),
                           std::istreambuf_iterator<char>());
    std::size_t lines = text.empty() ? 0 : 1;
    for (const char ch : text) if (ch == '\n') ++lines;
    return dryc::SourceFile{path, text.size(), lines, dryc::file_fingerprint(path)};
}

} // namespace

int main() {
    assert(dryc::clang_backend_compiled());

    const fs::path root = fs::temp_directory_path() / "dryc-native-cycle09";
    fs::remove_all(root);
    fs::create_directories(root);

    const char *left = R"C(
#include "shared.h"
#include "a_only.h"
static int helper(int z) { return z + A_ONLY; }
static int alpha(int x) {
    int y = BUMP(helper(x));
    y *= 2;
    if (y > 20) y -= 3;
    return y;
}
struct Pair { int a; int b; };
static void fill(int *out, int choose) {
    if (choose) *out = 1;
    else *out = 2;
}
static void partial(struct Pair *out) { out->a = 1; }
static void guarded(int *out) { if (out) *out = 1; }
static int unsafe_read(int *value) { return *value; }
static int offset_read(int *value) { return *(value + 1); }
)C";
    const char *right = R"C(
#include "shared.h"
static int helper(int z) { return z + 1; }
static int beta(int value) {
    int result = BUMP(helper(value));
    result *= 2;
    if (result > 20) result -= 3;
    return result;
}
static void fill2(int *out, int choose) {
    if (choose) *out = 3;
    else *out = 4;
}
)C";

    const fs::path a = root / "a.c";
    const fs::path b = root / "b.c";
    const fs::path header = root / "shared.h";
    const fs::path a_only_header = root / "a_only.h";
    std::ofstream(header) << "#define BUMP(v) ((v) + 1)\n";
    std::ofstream(a_only_header) << "#define A_ONLY 1\n";
    std::ofstream(a) << left;
    std::ofstream(b) << right;

    std::ofstream cdb(root / "compile_commands.json");
    cdb << "[\n"
        << " {\"directory\":\"" << root.string()
        << "\",\"arguments\":[\"clang\",\"-std=c17\",\"-c\",\""
        << a.string() << "\"],\"file\":\"" << a.string() << "\"},\n"
        << " {\"directory\":\"" << root.string()
        << "\",\"arguments\":[\"clang\",\"-std=c17\",\"-c\",\""
        << b.string() << "\"],\"file\":\"" << b.string() << "\"}\n"
        << "]\n";
    cdb.close();

    std::vector<dryc::SourceFile> files{
        source_file(a), source_file(b), source_file(header), source_file(a_only_header)};
    const fs::path cache = root / ".dryc" / "cache" / "semantic-v1";
    const auto index = dryc::build_semantic_index(
        root, root / "compile_commands.json", files, cache);
    assert(index.available);
    assert(index.backend == dryc::AnalysisBackend::clang_ast);
    assert(index.translation_units == 2);
    assert(index.functions.size() >= 4);
    assert(index.call_edges.size() >= 2);
    assert(index.dependency_edges.size() >= 3);
    assert(index.token_provenance.size() == 2);
    assert(index.macro_expansions >= 2);
    assert(index.semantic_cache_misses == 2);
    assert(index.semantic_cache_writes == 2);
    assert(index.translation_units_reparsed == 2);
    assert(index.native_clone_tus_executed == 2);
    assert(index.native_clone_tus_replayed == 0);
    assert(index.native_clone_bodies_considered > 0);
    assert(index.translation_unit_paths_reparsed.size() == 2);
    assert(!index.parameter_flow.empty());
    bool saw_safe_output = false;
    bool saw_unsafe_read = false;
    bool saw_partial_not_whole = false;
    bool saw_incomplete_guarded = false;
    bool saw_pointer_arithmetic_reason = false;
    for (const auto &flow : index.parameter_flow) {
        if ((flow.function_name == "fill" || flow.function_name == "fill2") &&
            flow.parameter_name == "out") {
            saw_safe_output = saw_safe_output ||
                (flow.whole_pointee_overwritten_on_all_paths &&
                 !flow.read_before_whole_pointee_overwrite && !flow.escape_observed &&
                 flow.model_complete && flow.model_completeness == "complete");
        }
        if (flow.function_name == "unsafe_read" && flow.parameter_name == "value") {
            saw_unsafe_read = flow.read_before_whole_pointee_overwrite &&
                              !flow.whole_pointee_overwritten_on_all_paths &&
                              flow.model_complete && flow.model_completeness == "complete";
        }
        if (flow.function_name == "partial" && flow.parameter_name == "out") {
            saw_partial_not_whole = !flow.whole_pointee_overwritten_on_all_paths;
        }
        if (flow.function_name == "guarded" && flow.parameter_name == "out") {
            saw_incomplete_guarded = !flow.model_complete &&
                std::find(flow.model_incompleteness_reasons.begin(), flow.model_incompleteness_reasons.end(),
                          "unmodeled-direct-parameter-use") != flow.model_incompleteness_reasons.end();
        }
        if (flow.function_name == "offset_read" && flow.parameter_name == "value") {
            saw_pointer_arithmetic_reason = !flow.model_complete &&
                std::find(flow.model_incompleteness_reasons.begin(), flow.model_incompleteness_reasons.end(),
                          "pointer-arithmetic") != flow.model_incompleteness_reasons.end();
        }
    }
    assert(saw_safe_output);
    assert(saw_unsafe_read);
    assert(saw_partial_not_whole);
    assert(saw_incomplete_guarded);
    assert(saw_pointer_arithmetic_reason);

    const auto reused = dryc::build_semantic_index(
        root, root / "compile_commands.json", files, cache);
    assert(reused.semantic_cache_hits == 2);
    assert(reused.semantic_cache_misses == 0);
    assert(reused.translation_units_reused == 2);
    assert(reused.native_clone_tus_executed == 0);
    assert(reused.native_clone_tus_replayed == 2);
    assert(reused.native_clone_bodies_considered == 0);
    assert(reused.translation_unit_paths_reused.size() == 2);
    if (dryc::clang_dependency_scanner_compiled()) {
        const std::string scanner_status = dryc::clang_dependency_scanner_status();
        assert(scanner_status.find("constructor API") != std::string::npos ||
               scanner_status.find("options API") != std::string::npos);
        assert(reused.dependency_preflight_scans == 2);
        assert(reused.dependency_preflight_invalidations == 0);
        assert(reused.dependency_preflight_failures == 0);
    }
    assert(reused.functions.size() == index.functions.size());
    assert(reused.parameter_flow.size() == index.parameter_flow.size());

    // A private header invalidates only the TU that actually observed it.
    std::ofstream(a_only_header) << "#define A_ONLY 2\n";
    files = {source_file(a), source_file(b), source_file(header), source_file(a_only_header)};
    const auto private_header_changed = dryc::build_semantic_index(
        root, root / "compile_commands.json", files, cache);
    assert(private_header_changed.semantic_cache_hits == 1);
    assert(private_header_changed.semantic_cache_misses == 1);
    assert(private_header_changed.translation_units_reused == 1);
    assert(private_header_changed.translation_units_reparsed == 1);
    assert(private_header_changed.native_clone_tus_executed == 1);
    assert(private_header_changed.native_clone_tus_replayed == 1);
    assert(private_header_changed.native_clone_bodies_considered > 0);

    // One C translation-unit content change invalidates only that TU.
    std::ofstream(a, std::ios::app) << "\nstatic int only_a_changed(void) { return 9; }\n";
    files = {source_file(a), source_file(b), source_file(header), source_file(a_only_header)};
    const auto one_changed = dryc::build_semantic_index(
        root, root / "compile_commands.json", files, cache);
    assert(one_changed.semantic_cache_hits == 1);
    assert(one_changed.semantic_cache_misses == 1);
    assert(one_changed.translation_units_reused == 1);
    assert(one_changed.translation_units_reparsed == 1);
    assert(one_changed.native_clone_tus_executed == 1);
    assert(one_changed.native_clone_tus_replayed == 1);

    // A shared header invalidates both TUs because both compiler-observed
    // dependency shards name it explicitly.
    std::ofstream(header) << "#define BUMP(v) ((v) + 2)\n";
    files = {source_file(a), source_file(b), source_file(header), source_file(a_only_header)};
    const auto header_changed = dryc::build_semantic_index(
        root, root / "compile_commands.json", files, cache);
    assert(header_changed.semantic_cache_hits == 0);
    assert(header_changed.semantic_cache_misses == 2);
    assert(header_changed.translation_units_reused == 0);
    assert(header_changed.translation_units_reparsed == 2);
    assert(header_changed.native_clone_tus_executed == 2);
    assert(header_changed.native_clone_tus_replayed == 0);

    for (const auto &fact : index.functions) {
        assert(!fact.name.empty());
        assert(!fact.canonical_type.empty());
        assert(!fact.ast_fingerprint.empty());
        assert(!fact.cfg_fingerprint.empty());
        assert(!fact.effect_fingerprint.empty());
        assert(fact.cfg_blocks > 0);
    }
    for (const auto &tokens : index.token_provenance) {
        assert(tokens.spelled_tokens > 0);
        assert(tokens.expanded_tokens > 0);
        assert(!tokens.spelled_fingerprint.empty());
        assert(!tokens.expanded_fingerprint.empty());
        assert(!tokens.expansion_map_fingerprint.empty());
    }

    // Cycle 19 end-to-end native slicing: commit one complete scan, then change
    // a private dependency. The project graph predicts only the dependent TU;
    // semantic shard reuse must replay the other TU while CloneDetector executes
    // only in the invalidated TU, and the semantic contribution closure is sliced.
    dryc::ScanOptions scan_options;
    scan_options.backend = dryc::BackendPreference::clang;
    scan_options.persistent_cache = true;
    scan_options.verify_incremental = false;
    scan_options.max_clusters = 100;
    const auto scan_cold = dryc::scan_tree(root, scan_options);
    dryc::save_project_graph(scan_cold);
    std::ofstream(a_only_header) << "#define A_ONLY 3\n";
    const auto scan_dirty = dryc::scan_tree(root, scan_options);
    assert(scan_dirty.incremental_graph_available);
    assert(scan_dirty.incremental_source_changes == 1);
    assert(scan_dirty.semantic.translation_units_reparsed == 1);
    assert(scan_dirty.semantic.translation_units_reused == 1);
    assert(scan_dirty.semantic.native_clone_tus_executed == 1);
    assert(scan_dirty.semantic.native_clone_tus_replayed == 1);
    assert(scan_dirty.detector_actual_semantic_tus == 1);
    assert(scan_dirty.detector_predicted_semantic_tus >= 1);
    assert(scan_dirty.semantic_support_sliced);

    const auto clusters = dryc::semantic_clone_clusters(index);
    bool saw_native_signal = false;
    for (const auto &cluster : clusters) {
        saw_native_signal = saw_native_signal ||
            cluster.kind == dryc::CloneKind::clang_type2 ||
            cluster.kind == dryc::CloneKind::ast_structural;
    }
    assert(saw_native_signal);

    fs::remove_all(root);
    std::cout << "dryc native tests: ok\n";
    return 0;
}
