include(CheckCXXSourceCompiles)

# Probe the dependency-scanning service by compiling the API we intend to use.
# Do not infer this from LLVM_VERSION_MAJOR: LLVM has changed this API at
# development/release boundaries, and downstream packages may backport pieces.
function(dryc_detect_clang_dependency_scanner out_api)
    set(_saved_required_includes "${CMAKE_REQUIRED_INCLUDES}")
    set(_saved_try_compile_target_type "${CMAKE_TRY_COMPILE_TARGET_TYPE}")

    set(CMAKE_REQUIRED_INCLUDES ${ARGN})
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

    # The checks are cheap and must follow the SDK currently selected for this
    # configure, even when a build directory survived a package upgrade.
    unset(DRYC_CLANG_DEPS_OPTIONS_API_AVAILABLE CACHE)
    unset(DRYC_CLANG_DEPS_CONSTRUCTOR_API_AVAILABLE CACHE)

    check_cxx_source_compiles([=[
        #include <clang/DependencyScanning/DependencyScanningService.h>
        #include <utility>
        int main() {
            clang::dependencies::DependencyScanningServiceOptions options;
            options.Mode = clang::dependencies::ScanningMode::DependencyDirectivesScan;
            options.EmitWarnings = false;
            options.ReportAbsolutePaths = true;
            clang::dependencies::DependencyScanningService service(std::move(options));
            (void)service;
            return 0;
        }
    ]=] DRYC_CLANG_DEPS_OPTIONS_API_AVAILABLE)

    if(NOT DRYC_CLANG_DEPS_OPTIONS_API_AVAILABLE)
        check_cxx_source_compiles([=[
            #include <clang/DependencyScanning/DependencyScanningService.h>
            int main() {
                clang::dependencies::DependencyScanningService service(
                    clang::dependencies::ScanningMode::DependencyDirectivesScan,
                    clang::dependencies::ScanningOutputFormat::Full);
                (void)service;
                return 0;
            }
        ]=] DRYC_CLANG_DEPS_CONSTRUCTOR_API_AVAILABLE)
    endif()

    if(DRYC_CLANG_DEPS_OPTIONS_API_AVAILABLE)
        set(_api "options")
    elseif(DRYC_CLANG_DEPS_CONSTRUCTOR_API_AVAILABLE)
        set(_api "constructor")
    else()
        set(_api "unsupported")
    endif()

    set(CMAKE_REQUIRED_INCLUDES "${_saved_required_includes}")
    set(CMAKE_TRY_COMPILE_TARGET_TYPE "${_saved_try_compile_target_type}")
    set(${out_api} "${_api}" PARENT_SCOPE)
endfunction()
