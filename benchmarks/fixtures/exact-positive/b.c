static int exact_reduce(const int *xs, int n) {
    int total = 0;
    for (int i = 0; i < n; ++i) {
        if (xs[i] > 0) {
            total += xs[i];
        }
    }
    return total;
}
