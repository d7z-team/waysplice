//go:build !darwin

package netlisten

func GrowUDPWriteBuffer(socket any) {}
