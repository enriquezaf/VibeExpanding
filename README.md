# VibeExpanding
Runtime patch the vibe-rs binary to force thinking/tool-call groups to always render expanded.

gcc -shared -fPIC -O2 -Wall -Wextra -o no-collapse.so no-collapse.c
LD_PRELOAD=/path/no-collapse.so vibe

For https://github.com/mistralai/mistral-vibe
