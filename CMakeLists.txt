cmake_minimum_required(VERSION 3.16)
project(dzolvask LANGUAGES CXX)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Threads REQUIRED)

add_executable(dzolvask-server server/src/main.cpp)
target_include_directories(dzolvask-server PRIVATE common)
target_compile_options(dzolvask-server PRIVATE -Wall -Wextra)

add_executable(dz client/src/dz.cpp)
target_include_directories(dz PRIVATE common)
target_compile_options(dz PRIVATE -Wall -Wextra)
target_link_libraries(dz PRIVATE Threads::Threads)
