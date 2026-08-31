int beta(int value) {
    int result = value + 1;
    result *= 2;
    if (result > 20) {
        result -= 3;
    }
    return result;
}
