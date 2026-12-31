package process

import (
	"errors"
	"flag"
	"io/fs"
	"net"
	"os"

	log "github.com/sirupsen/logrus"
)

// ExitConfig is the exit code for wrong settings: another start cannot help before somebody changes something. That is a flag, a value, or
// the content of a file. It is EX_CONFIG of sysexits.h. Everything else that ends a program too early is 1, and 2 is a crash, as of every
// Go program.
const ExitConfig = 78

// ExitCode returns the exit code for an error of the start. It is 1 if the next start may work without any change of the settings: when a
// file cannot be read, for whatever reason, because its disk may come later, for example; when a port is taken; or when an address or a name
// is not there at the moment. Otherwise, it is ExitConfig.
func ExitCode(err error) int {
	var wrong *net.AddrError
	var lookup *net.DNSError
	var network *net.OpError
	var file *fs.PathError
	switch {
	case errors.As(err, &wrong): // such as an address without a port; inside a net.OpError as well
		return ExitConfig
	case errors.As(err, &lookup) && lookup.Err == "unknown port": // a name in place of the number
		return ExitConfig
	case lookup != nil, errors.As(err, &network), errors.As(err, &file):
		return 1
	}
	return ExitConfig
}

// Fail logs err like log.Fatal, and ends the program with this code.
func Fail(err error, code int) {
	log.StandardLogger().Log(log.FatalLevel, err)
	os.Exit(code)
}

// ParseFlags is flag.Parse, except that a wrong flag ends the program with ExitConfig and not with 2.
func ParseFlags() {
	flag.CommandLine.Init(os.Args[0], flag.ContinueOnError)
	switch err := flag.CommandLine.Parse(os.Args[1:]); { // it has said what is wrong
	case errors.Is(err, flag.ErrHelp):
		os.Exit(0)
	case err != nil:
		os.Exit(ExitConfig)
	}
}
