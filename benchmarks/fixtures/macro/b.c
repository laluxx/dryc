#define APPLY_OTHER(X) ((X) * 2 + 1)
int macro_beta(int value) {
    int result = APPLY_OTHER(value);
    if (result > 30) result -= 4;
    return result;
}
