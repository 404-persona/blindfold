load("@rules_cc//cc:cc_library.bzl", "cc_library")
load("@rules_cc//cc:cc_static_library.bzl", "cc_static_library")
load("@rules_cc//cc:cc_test.bzl", "cc_test")

cc_library(
    name = "bf_pir_client",
    srcs = ["bf_pir_client.cc"],
    hdrs = ["bf_pir_client.h"],
    visibility = ["//visibility:public"],
    deps = [
        "//params",
        "//wire",
        "@boringssl//:crypto",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "@com_google_absl//absl/strings:string_view",
        "@hintless_pir//hintless_simplepir:client",
        "@hintless_pir//hintless_simplepir:parameters",
        "@hintless_pir//hintless_simplepir:serialization_cc_proto",
    ],
)

# One archive with all transitive dependencies, for linking from Rust.
cc_static_library(
    name = "bf_pir_client_static",
    visibility = ["//visibility:public"],
    deps = [":bf_pir_client"],
)

cc_test(
    name = "capi_test",
    srcs = ["capi_test.cc"],
    deps = [
        ":bf_pir_client",
        "//params",
        "//wire",
        "@com_github_google_googletest//:gtest_main",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "@hintless_pir//hintless_simplepir:client",
        "@hintless_pir//hintless_simplepir:database_hwy",
        "@hintless_pir//hintless_simplepir:parameters",
        "@hintless_pir//hintless_simplepir:serialization_cc_proto",
        "@hintless_pir//hintless_simplepir:server",
    ],
)
