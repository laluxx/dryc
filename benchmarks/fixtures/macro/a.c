#define APPLY_STEP(X) ((X) * 2 + 1)
int macro_alpha(int x) {
    int y = APPLY_STEP(x);
    if (y > 30) y -= 4;
    return y;
}
