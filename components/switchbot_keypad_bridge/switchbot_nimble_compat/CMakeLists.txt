idf_component_register(REQUIRES esp-nimble-cpp)

# NimBLEUtils.h and NimBLEEddystoneTLM.h use uint*_t without including
# stdint.h. A global forced include also changes ESPHome's libc detection.
idf_component_get_property(nimble_lib esp-nimble-cpp COMPONENT_LIB)
target_compile_options(${nimble_lib} PRIVATE -includestdint.h)
