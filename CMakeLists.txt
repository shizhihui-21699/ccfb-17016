cmake_minimum_required(VERSION 3.20)
project(sioc C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(LLVM REQUIRED CONFIG)
find_package(Clang REQUIRED CONFIG)

message(STATUS "sioc: LLVM ${LLVM_PACKAGE_VERSION}")
message(STATUS "sioc: LLVM_DIR ${LLVM_DIR}")

add_executable(sioc
  src/main.cpp
  src/Identity.cpp
  src/Frontend.cpp
  src/Linker.cpp
  src/OrderGraph.cpp
  src/Diagnose.cpp
  src/Fixit.cpp
)

target_include_directories(sioc SYSTEM PRIVATE
  ${LLVM_INCLUDE_DIRS}
  ${CLANG_INCLUDE_DIRS}
)
target_include_directories(sioc PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_definitions(sioc PRIVATE ${LLVM_DEFINITIONS})

target_link_libraries(sioc PRIVATE clang-cpp LLVM)

# The Homebrew llvm libs are dylibs in ${LLVM_LIBRARY_DIR}; bake an rpath so the
# binary runs from anywhere.
set_target_properties(sioc PROPERTIES
  INSTALL_RPATH "${LLVM_LIBRARY_DIR}"
  BUILD_RPATH "${LLVM_LIBRARY_DIR}"
)

install(TARGETS sioc RUNTIME DESTINATION bin)
