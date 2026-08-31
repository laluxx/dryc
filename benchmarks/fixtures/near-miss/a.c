int clamp_scale_a(int value) {
    int result = value + 1;
    result *= 2;
    if (result > 40) result = 40;
    if (result < 0) result = 0;
    result += 7;
    return result;
}
