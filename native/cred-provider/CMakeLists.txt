cmake_minimum_required(VERSION 3.20)
project(Tier2CredProvider LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(Tier2CredProvider SHARED
    DllMain.cpp
    PipeClient.cpp
    Tier2Provider.cpp
    Tier2CredProvider.def
)

target_compile_definitions(Tier2CredProvider PRIVATE UNICODE _UNICODE)
target_link_libraries(Tier2CredProvider PRIVATE credui secur32 ole32 uuid advapi32)
set_target_properties(Tier2CredProvider PROPERTIES
    OUTPUT_NAME "Tier2CredProvider"
    PREFIX ""
)
