import Foundation
import XCTest

@testable import Bhwi

final class BindingCompatibilityTests: XCTestCase {
  func testUnexpectedHostPromptDoesNotReachDeviceOrHTTP() async throws {
    let link = FakeLink(replies: [Data()])
    let prompt = Transmit(
      payload: Data(), encrypted: false, recipient: .host(request: .pinMatrix(kind: .current)))
    do {
      _ = try await Hwi.deliver(transmit: prompt, link: link, http: nil)
      XCTFail("An unsupported host request must not be sent")
    } catch HwiError.BadState(let message) {
      XCTAssertTrue(message.contains("host interaction"))
    }
    let calls = await link.recordedCalls()
    XCTAssertTrue(calls.isEmpty)
  }

  func testLedgerPolicyIsPassedToNativeValidationBeforeIO() async throws {
    let channel = ScriptedHid(reads: [])
    let session = HwiSession.ledgerUSB(hid: channel)
    // Synthetic unsigned transaction with one empty input and one zero-value output.
    let transaction =
      "0200000001" + String(repeating: "00", count: 36)
      + "00ffffffff0100000000000000000000000000"
    let psbt = Data(hex: "70736274ff01003c" + transaction + "000000").base64EncodedString()
    let policy = WalletPolicy(name: "demo", descriptor: "", ledgerHmac: Data())
    do {
      _ = try await session.signPsbt(psbt, walletPolicy: policy)
      XCTFail("An empty registration token must fail preflight")
    } catch HwiError.InvalidInput(let message) {
      XCTAssertTrue(message.contains("HMAC"), "Expected the policy-specific error")
    }
    let writes = await channel.recordedWrites()
    XCTAssertTrue(writes.isEmpty)
  }

  func testLedgerRefusalSurvivesMultipleExchanges() async throws {
    let fixture: ReportFixture = try fixture("ledger_refused.json")
    let channel = ScriptedHid(reads: fixture.reads.map(Data.init(hex:)))
    let session = HwiSession.ledgerUSB(hid: channel)
    do {
      _ = try await session.displayAddress(path: "m/84'/1'/0'/0/0", display: true)
      XCTFail("The recorded refusal must surface as UserRefused")
    } catch HwiError.UserRefused {}
    let writes = await channel.recordedWrites()
    XCTAssertEqual(writes.map(\.hex), fixture.writes)
  }
}
