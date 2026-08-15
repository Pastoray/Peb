add_executable(peb_benchmarks benchmarks.cpp)
target_link_libraries(
  peb_benchmarks PRIVATE 
  peb_core 
  benchmark::benchmark
)
