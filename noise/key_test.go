package noise

import (
	"bytes"
	"strings"
	"testing"
)

// Key files may come from editors that add a byte order mark, CRLF or spaces.
func TestReadKeyWithSpace(t *testing.T) {
	key := bytes.Repeat([]byte{0xab}, KeyLen)
	encoded := EncodeKey(key)
	for _, input := range []string{
		encoded + "\r\n",
		encoded + "\r",
		"\ufeff" + encoded,
		"\ufeff" + encoded + "\r\n",
		" \t" + encoded + " \t\n",
	} {
		output, err := ReadKey(strings.NewReader(input))
		if err != nil || !bytes.Equal(output, key) {
			t.Errorf("%+q: got %x, %v", input, output, err)
		}
	}
	for _, input := range []string{encoded[:10] + " " + encoded[10:], encoded + "\r\nx", "not a key"} {
		if _, err := ReadKey(strings.NewReader(input)); err == nil {
			t.Errorf("%+q: expected an error", input)
		}
	}
	_, err := ReadKey(strings.NewReader("not a key"))
	if err == nil || !strings.HasPrefix(err.Error(), "invalid hex key") {
		t.Errorf("got error %v", err)
	}
}
