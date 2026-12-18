package platform

// Missing values indicate an unsupported check or a channel not yet created.
type BackgroundStatus struct {
	BatteryExempt, StandbyRestricted       bool
	Restricted                             *bool
	Notifications                          bool
	VPNNotifications, ForwardNotifications *bool
}

type BackgroundSettings struct {
	Read func() (BackgroundStatus, error)
	Open func(target string) error
}
