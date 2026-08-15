file(GLOB PEB_TESTS *.cpp)
add_executable(peb_tests ${PEB_TESTS})

target_link_libraries(
  peb_tests PRIVATE 
  peb_core
  GTest::gtest_main
)

include(GoogleTest)
gtest_discover_tests(peb_tests)
