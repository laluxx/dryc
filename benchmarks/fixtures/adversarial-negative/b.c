int first_positive(int *values, int n) {
    int i = n - 1;
    while (i >= 0) {
        if (values[i] > 0) return values[i];
        --i;
    }
    return -1;
}
