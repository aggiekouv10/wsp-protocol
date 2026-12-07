class Wsp < Formula
  desc "Post-quantum, erasure-coded UDP transport protocol, universal HTTP/AI bridge, and 32-export C-ABI"
  homepage "https://github.com/aggiekouv10/wsp-protocol"
  version "1.2.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/aggiekouv10/wsp-protocol/releases/download/v1.2.0/wsp-macos-arm64.tar.gz"
    else
      url "https://github.com/aggiekouv10/wsp-protocol/releases/download/v1.2.0/wsp-macos-x64.tar.gz"
    end
  end

  on_linux do
    url "https://github.com/aggiekouv10/wsp-protocol/releases/download/v1.2.0/wsp-linux-x64.tar.gz"
  end

  def install
    bin.install "bin/wsp"
    lib.install Dir["lib/*"]
    include.install "include/wsp.h"
  end

  test do
    assert_match "ALL WSP-TP MASS-ADOPTION SUBSYSTEMS HEALTHY", shell_output("#{bin}/wsp doctor")
  end
end
