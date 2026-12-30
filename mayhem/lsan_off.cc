// Leak detection is off for every fuzz target (docs/rules/c.md): ASan and UBSan stay active.
extern "C" int __lsan_is_turned_off() { return 1; }
