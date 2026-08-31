int clamp_scale_b(int input) {
    int output = input + 1;
    output *= 2;
    if (output > 40) output = 40;
    if (output < 0) output = 0;
    output += 9;
    return output;
}
