load("@rules_cc//cc:cc_library.bzl", "cc_library")
load("@rules_cc//cc:cc_test.bzl", "cc_test")

cc_library(
    name = "wire",
    srcs = ["wire.cc"],
    hdrs = ["wire.h"],
    visibility = ["//visibility:public"],
    deps = [
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "@com_google_absl//absl/strings",
        "@com_google_absl//absl/strings:string_view",
        "@hintless_pir//hintless_simplepir:client",
        "@hintless_pir//hintless_simplepir:parameters",
        "@hintless_pir//hintless_simplepir:serialization_cc_proto",
        "@hintless_pir//hintless_simplepir:server",
        "@hintless_pir//linpir:serialization_cc_proto",
    ],
)

cc_test(
    name = "wire_test",
    srcs = ["wire_test.cc"],
    deps = [
        ":wire",
        "//params",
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
