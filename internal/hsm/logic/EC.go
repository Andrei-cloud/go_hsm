package logic

// ExecuteEC verifies an interchange PIN using Visa/ABA PVV under Variant LMK or Key Block LMK ('S').
func ExecuteEC(input []byte) ([]byte, error) {
	return verifyVisaPVV("EC", "ED", zpkKeyType, []string{"P0", "72"}, false, input)
}
