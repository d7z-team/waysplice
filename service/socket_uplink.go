//go:build windows || (darwin && !ios)

package service

import (
	"fmt"

	"gopkg.d7z.net/waysplice/internal/netlisten"
)

// Capture the physical defaults before installing any tunnel routes.
func (c *config) prepareUplink() error {
	if c.Interface.Mode != "tun" || c.host.SocketControl != nil {
		return nil
	}
	name := c.Interface.Name
	current, err := netlisten.PhysicalUplinks(name)
	if err != nil {
		return err
	}
	if current[0].Index == 0 && current[1].Index == 0 && len(c.Routes.Accept) != 0 {
		return fmt.Errorf("%w: no physical default route", ErrInterfaceUnavailable)
	}
	if err := c.bindUplinks(current); err != nil {
		return err
	}
	c.checkUplink = func() error {
		next, err := netlisten.PhysicalUplinks(name)
		if err != nil || next != current {
			return ErrInterfaceUnavailable
		}
		return nil
	}
	return nil
}
