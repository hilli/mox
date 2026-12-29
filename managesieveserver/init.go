package managesieveserver

import (
	mox "github.com/mjl-/mox/mox-"
	"github.com/mjl-/mox/sievefilter"
)

func init() {
	// Also done by imapserver and smtpserver. Needed here for tests of this package.
	mox.LimitersInit()

	// Default validator. Hosts may replace via SetValidator.
	SetValidator(sievefilter.Validate)
}
