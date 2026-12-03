# Drop-in CMake package config for prebuilt melee-pack C release archives.
#
# Usage:
#   list(APPEND CMAKE_PREFIX_PATH "/path/to/melee-pack-c-<target>")
#   find_package(MeleePack REQUIRED)
#   target_link_libraries(my_app PRIVATE MeleePack::static)  # or MeleePack::shared

get_filename_component(_mp_root "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)

if(NOT TARGET MeleePack::static)
    if(WIN32 AND MSVC)
        set(_mp_static_lib "${_mp_root}/lib/melee_pack.lib")
    else()
        set(_mp_static_lib "${_mp_root}/lib/libmelee_pack.a")
    endif()
    if(EXISTS "${_mp_static_lib}")
        add_library(MeleePack::static STATIC IMPORTED)
        set_target_properties(MeleePack::static PROPERTIES
            IMPORTED_LOCATION "${_mp_static_lib}"
            INTERFACE_INCLUDE_DIRECTORIES "${_mp_root}/include"
            INTERFACE_COMPILE_DEFINITIONS "MELEE_PACK_STATIC"
        )
        if(WIN32)
            set_property(TARGET MeleePack::static APPEND PROPERTY INTERFACE_LINK_LIBRARIES ws2_32 userenv bcrypt ntdll)
        else()
            set_property(TARGET MeleePack::static APPEND PROPERTY INTERFACE_LINK_LIBRARIES pthread dl m)
        endif()
    endif()
endif()

if(NOT TARGET MeleePack::shared)
    if(WIN32 AND MSVC)
        set(_mp_shared_lib "${_mp_root}/lib/melee_pack.dll")
        set(_mp_import_lib "${_mp_root}/lib/melee_pack.dll.lib")
    elseif(APPLE)
        set(_mp_shared_lib "${_mp_root}/lib/libmelee_pack.dylib")
    else()
        set(_mp_shared_lib "${_mp_root}/lib/libmelee_pack.so")
    endif()
    if(EXISTS "${_mp_shared_lib}")
        add_library(MeleePack::shared SHARED IMPORTED)
        set_target_properties(MeleePack::shared PROPERTIES
            IMPORTED_LOCATION "${_mp_shared_lib}"
            INTERFACE_INCLUDE_DIRECTORIES "${_mp_root}/include"
        )
        if(DEFINED _mp_import_lib AND EXISTS "${_mp_import_lib}")
            set_target_properties(MeleePack::shared PROPERTIES IMPORTED_IMPLIB "${_mp_import_lib}")
        endif()
    endif()
endif()

if(NOT TARGET MeleePack::MeleePack)
    if(TARGET MeleePack::static)
        add_library(MeleePack::MeleePack ALIAS MeleePack::static)
    elseif(TARGET MeleePack::shared)
        add_library(MeleePack::MeleePack ALIAS MeleePack::shared)
    endif()
endif()

unset(_mp_root)
unset(_mp_static_lib)
unset(_mp_shared_lib)
unset(_mp_import_lib)
