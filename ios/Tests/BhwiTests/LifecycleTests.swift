import Foundation
import XCTest

@testable import Bhwi

/// A callback-based HID adapter. Aborting a read causes the platform to report
/// a disconnect. A late report would still be readable on the old connection.
private actor InterruptibleHid: HidChannel {
  let entered: XCTestExpectation
  private var pending: CheckedContinuation<Data, Error>?
  private var buffered: Data?
  private(set) var writes = 0
  private(set) var aborts = 0

  init(entered: XCTestExpectation) { self.entered = entered }

  func send(_ report: Data) async throws -> Int {
    writes += 1
    return report.count
  }

  func receive(maxLength: Int) async throws -> Data {
    if let buffered { return buffered.prefix(maxLength) }
    return try await withTaskCancellationHandler {
      try Task.checkCancellation()
      return try await withCheckedThrowingContinuation {
        pending = $0
        entered.fulfill()
      }
    } onCancel: {
      Task { await self.abortRead() }
    }
  }

  private func abortRead() {
    guard let read = pending else { return }
    pending = nil
    aborts += 1
    read.resume(throwing: TransportError.disconnected)
  }

  func receiveLateReport(_ report: Data) {
    if let read = pending {
      pending = nil
      read.resume(returning: report)
    } else {
      buffered = report
    }
  }
}

private final class CheckedInterpreter: InterpProtocol {
  private let native: Interp

  // Keep the native factory off the main actor too.
  static func make() async -> CheckedInterpreter { CheckedInterpreter() }

  private init() {
    XCTAssertFalse(Thread.isMainThread)
    native = Interp.newLedger()
  }

  func start(cmd: HwiCommand) throws -> Transmit {
    XCTAssertFalse(Thread.isMainThread)
    return try native.start(cmd: cmd)
  }

  func exchange(reply: Data) throws -> Transmit? {
    XCTAssertFalse(Thread.isMainThread)
    return try native.exchange(reply: reply)
  }

  func end() throws -> HwiResponse {
    XCTAssertFalse(Thread.isMainThread)
    return try native.end()
  }
}

final class LifecycleTests: XCTestCase {
  func testCancellationUnblocksReadAndRetiresConnectionBeforeLateReply() async throws {
    let reports: ReportFixture = try fixture("ledger_get_master_fingerprint.json")
    let entered = expectation(description: "read registered")
    let finished = expectation(description: "command terminated without receiving a reply")
    let channel = InterruptibleHid(entered: entered)
    let session = HwiSession.ledgerUSB(hid: channel)
    let active = Task {
      defer { finished.fulfill() }
      return try await session.getMasterFingerprint()
    }
    await fulfillment(of: [entered], timeout: 3)
    active.cancel()
    await fulfillment(of: [finished], timeout: 3)

    // Deliberately inject a valid frame after the deadline for unblocking.
    // It must never satisfy a subsequent request on this session.
    await channel.receiveLateReport(Data(hex: reports.reads[0]))
    let aborts = await channel.aborts
    XCTAssertEqual(aborts, 1)
    do {
      _ = try await active.value
      XCTFail("Cancelled command produced a result")
    } catch {
      XCTAssertTrue(error is CancellationError, "Cancellation must win over the abort error")
    }
    try await assertClosed(session)
    let writes = await channel.writes
    XCTAssertEqual(writes, 1)
  }

  func testDisconnectFromTransportStaysDistinctAndPreventsReuse() async throws {
    let channel = ScriptedHid(reads: [])
    let session = HwiSession.ledgerUSB(hid: channel)
    do {
      _ = try await session.getMasterFingerprint()
      XCTFail("Expected a transport disconnect")
    } catch {
      XCTAssertEqual(error as? TransportError, .disconnected)
    }
    try await assertClosed(session)
    let writes = await channel.recordedWrites()
    XCTAssertEqual(writes.count, 1)
  }

  private func assertClosed(_ session: HwiSession) async throws {
    do {
      _ = try await session.getMasterFingerprint()
      XCTFail("Reused an interrupted connection")
    } catch HwiError.BadState(let message) {
      XCTAssertTrue(message.contains("disconnected"))
    } catch {
      XCTFail("Session reached the transport again")
    }
  }

  @MainActor
  func testMainActorCallerRunsNativeStepsAndTransportOffMain() async throws {
    XCTAssertTrue(Thread.isMainThread)
    let fixture: TransmitFixture = try fixture("transmit_ledger_fingerprint.json")
    let reply = Data(hex: fixture.exchanges[0].replyHex)
    let response = try await Hwi.runCommand(
      interp: await CheckedInterpreter.make(), command: .getMasterFingerprint,
      link: CheckedLink(reply: reply))
    guard case .fingerprint = response else { return XCTFail("Expected a fingerprint") }
    XCTAssertTrue(Thread.isMainThread)
  }

  #if compiler(>=6)
    func testBoundaryTypesAreSendable() {
      func requireSendable<T: Sendable>(_: T.Type) {}
      requireSendable((any Link).self)
      requireSendable((any HidChannel).self)
      requireSendable((any BleChannel).self)
      requireSendable((any SerialStream).self)
      requireSendable((any HttpBridge).self)
      requireSendable(Hwi.Pairing.self)
      requireSendable(HwiCommand.self)
      requireSendable(HwiResponse.self)
      requireSendable(Transmit.self)
    }
  #endif
}

private final class CheckedLink: Link {
  let reply: Data

  init(reply: Data) { self.reply = reply }

  func exchange(payload: Data, encrypted: Bool) async throws -> Data {
    XCTAssertFalse(Thread.isMainThread)
    return reply
  }
}
