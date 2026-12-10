load("@rules_cc//cc:cc_binary.bzl", "cc_binary")
load("@rules_cc//cc:cc_library.bzl", "cc_library")
load("@rules_cc//cc:cc_test.bzl", "cc_test")

cc_library(
    name = "pird_lib",
    srcs = ["pird_lib.cc"],
    hdrs = ["pird_lib.h"],
    visibility = ["//visibility:public"],
    deps = [
        "//params",
        "//wire",
        "@boringssl//:crypto",
        "@com_google_absl//absl/log",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/status:statusor",
        "@com_google_absl//absl/strings",
        "@com_google_absl//absl/strings:string_view",
        "@hintless_pir//hintless_simplepir:database_hwy",
        "@hintless_pir//hintless_simplepir:parameters",
        "@hintless_pir//hintless_simplepir:serialization_cc_proto",
        "@hintless_pir//hintless_simplepir:server",
        "@nlohmann_json//:json",
    ],
)

cc_binary(
    name = "pird",
    srcs = ["pird.cc"],
    visibility = ["//visibility:public"],
    deps = [
        ":pird_lib",
        "@com_google_absl//absl/status",
        "@com_google_absl//absl/strings",
    ],
)

cc_test(
    name = "pird_test",
    srcs = ["pird_test.cc"],
    deps = [
        ":pird_lib",
        "//capi:bf_pir_client",
        "//params",
        "//wire",
        "@boringssl//:crypto",
        "@com_github_google_googletest//:gtest_main",
        "@com_google_absl//absl/strings",
        "@hintless_pir//hintless_simplepir:serialization_cc_proto",
        "@nlohmann_json//:json",
    ],
)
