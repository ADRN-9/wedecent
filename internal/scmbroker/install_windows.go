//go:build windows

package scmbroker

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"wedecent.com/wedecent/internal/winservice"
)

const (
	brokerServiceName    = "WeDecentSCMBroker"
	brokerServiceAccount = `NT SERVICE\WeDecentSCMBroker`
)

// InstallService installs the broker only after the binary's signer matches
// the independently provisioned publisher policy. It never invents a trust pin.
func InstallService(executable string) error {
	if _, err := protectedPathComponents(executable); err != nil {
		return errors.New("broker service executable path must be absolute")
	}
	programFiles, err := programFilesPath()
	if err != nil {
		return fmt.Errorf("resolve Program Files known folder: %w", err)
	}
	if !filepath.IsAbs(programFiles) || !strings.EqualFold(filepath.Dir(executable), filepath.Join(programFiles, "WeDecent")) ||
		!strings.EqualFold(filepath.Base(executable), "wd-scm-broker.exe") {
		return errors.New("broker service executable must be Program Files\\WeDecent\\wd-scm-broker.exe")
	}
	imageFile, err := openInstalledProductExecutable(executable, "wd-scm-broker.exe")
	if err != nil {
		return fmt.Errorf("validate protected broker executable: %w", err)
	}
	defer imageFile.Close()
	publisherSHA256, err := verifyAuthenticodePublisherHandle(executable, imageFile.handle)
	if err != nil {
		return fmt.Errorf("verify broker service executable: %w", err)
	}
	policy, err := loadPublisherPolicy()
	if err != nil {
		return fmt.Errorf("load broker service publisher policy: %w", err)
	}
	if publisherSHA256 != policy.PublisherSHA256 {
		return errors.New("broker service executable is not signed by the provisioned WeDecent publisher")
	}

	if err := imageFile.revalidate(); err != nil {
		return err
	}
	if err := winservice.Install(winservice.InstallOptions{
		Name:        brokerServiceName,
		DisplayName: "WeDecent SCM Broker",
		Description: "Privileged, fail-closed WeDecent service broker",
		Account:     brokerServiceAccount,
		Executable:  executable,
		Automatic:   true,
	}); err != nil {
		return fmt.Errorf("install broker service: %w", err)
	}
	rollback := func(cause error) error {
		_ = winservice.Stop(brokerServiceName)
		_ = winservice.Uninstall(brokerServiceName)
		return cause
	}
	if err := winservice.EnableServiceSID(brokerServiceName); err != nil {
		return rollback(fmt.Errorf("enable broker service SID: %w", err))
	}
	if err := winservice.RestrictService(brokerServiceName); err != nil {
		return rollback(fmt.Errorf("restrict broker service object: %w", err))
	}
	if err := winservice.Start(brokerServiceName); err != nil {
		return rollback(fmt.Errorf("start broker service: %w", err))
	}
	return nil
}

// UninstallService stops and removes only the fixed WeDecent broker service.
func UninstallService() error {
	if err := winservice.Stop(brokerServiceName); err != nil {
		return fmt.Errorf("stop broker service: %w", err)
	}
	if err := winservice.Uninstall(brokerServiceName); err != nil {
		return fmt.Errorf("uninstall broker service: %w", err)
	}
	return nil
}
