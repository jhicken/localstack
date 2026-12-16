import XCTest
@testable import LStack

final class UpdaterTests: XCTestCase {
    func testVersionComparison() {
        XCTAssertTrue(UpdateRelease.isNewer("0.9.3", than: "0.9.2"))
        XCTAssertTrue(UpdateRelease.isNewer("0.10.0", than: "0.9.9"))
        XCTAssertTrue(UpdateRelease.isNewer("1.0.0", than: "0.99.99"))
        XCTAssertFalse(UpdateRelease.isNewer("0.9.2", than: "0.9.2"))
        XCTAssertFalse(UpdateRelease.isNewer("0.9.1", than: "0.9.2"))
        XCTAssertFalse(UpdateRelease.isNewer("garbage", than: "0.9.2"))
        XCTAssertTrue(UpdateRelease.isNewer("0.9.2", than: "dev"))
    }

    func testReleaseNeedsZipAndChecksumsForArch() throws {
        let full = try release(tag: "v1.2.3", assets: ["LStack-1.2.3-arm64.dmg", "LStack-1.2.3-arm64.zip", "LStack-1.2.3-arm64.sha256"])
        let r = try XCTUnwrap(UpdateRelease(full, arch: "arm64"))
        XCTAssertEqual(r.version, "1.2.3")
        XCTAssertEqual(r.zipName, "LStack-1.2.3-arm64.zip")
        XCTAssertEqual(r.checksums.lastPathComponent, "LStack-1.2.3-arm64.sha256")

        XCTAssertNil(UpdateRelease(full, arch: "x86_64"))
        XCTAssertNil(UpdateRelease(try release(tag: "v1.2.3", assets: ["LStack-1.2.3-arm64.zip"]), arch: "arm64"))
        XCTAssertNil(UpdateRelease(try release(tag: "v1.2.3", assets: ["LStack-1.2.3-arm64.zip", "LStack-1.2.3-arm64.sha256"], prerelease: true), arch: "arm64"))
    }

    func testChecksumLookup() {
        let listing = """
        aaaa1111  LStack-1.2.3-arm64.dmg
        BBBB2222 *LStack-1.2.3-arm64.zip
        """
        XCTAssertEqual(UpdateRelease.checksum(for: "LStack-1.2.3-arm64.zip", in: listing), "bbbb2222")
        XCTAssertEqual(UpdateRelease.checksum(for: "LStack-1.2.3-arm64.dmg", in: listing), "aaaa1111")
        XCTAssertNil(UpdateRelease.checksum(for: "LStack-1.2.3-arm64", in: listing))
    }

    private func release(tag: String, assets: [String], prerelease: Bool = false) throws -> UpdateRelease.GitHub {
        let list = assets.map { #"{"name": "\#($0)", "browser_download_url": "https://example.com/\#($0)"}"# }.joined(separator: ",")
        return try JSONDecoder().decode(UpdateRelease.GitHub.self, from: Data("""
        {"tag_name": "\(tag)", "html_url": "https://example.com/r", "draft": false, "prerelease": \(prerelease), "assets": [\(list)]}
        """.utf8))
    }
}
