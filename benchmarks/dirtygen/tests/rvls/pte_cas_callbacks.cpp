// SPDX-License-Identifier: MIT

#include <cstdint>
#include <cstring>
#include <functional>
#include <iostream>
#include <stdexcept>

#include "context.hpp"

namespace {

constexpr u64 kPte = 0x81005080;
constexpr u64 kOtherPte = kPte + 8;
constexpr u64 kClean = 0x0000000020480057;
constexpr u64 kDirty = 0x00000000204800d7;

const u8* bytes(const u64& value) {
    return reinterpret_cast<const u8*>(&value);
}

void require(bool condition, const char* message) {
    if(!condition) throw std::runtime_error(message);
}

void expectFailure(const std::function<void()>& body, const char* message) {
    try {
        body();
    } catch(const std::runtime_error&) {
        return;
    }
    throw std::runtime_error(message);
}

TraceMmuStore store(u64 address, u64 value, bool error) {
    TraceMmuStore item;
    item.address = address;
    item.length = 8;
    item.error = error;
    memcpy(item.bytes, &value, 8);
    return item;
}

// MC ACCESS page 57. Keep the guest instruction and the two stores in
// separate mappings so instruction fetch never needs a PTE update.
constexpr u64 pc = 0x58, sd = 0x00653023; // sd t1,0(a0)
constexpr u64 page = 0x49000, data = 0x81239000;
constexpr u64 root = 0x81000000, leaves = 0x81005000;
constexpr u64 leaf = leaves + (page >> 12) * 8;

void write64(Context& ctx, u64 address, u64 value) {
    ctx.memory.write(address, 8, reinterpret_cast<u8*>(&value));
}

u64 read64(Context& ctx, u64 address) {
    u64 value;
    ctx.memory.read(address, 8, reinterpret_cast<u8*>(&value));
    return value;
}

Hart& addHart(Context& ctx, unsigned id, unsigned translationCsr) {
    RvlsCpuConfig cfg;
    cfg.isa = "rv64imach_zicsr_zifencei_zicntr_svadu";
#ifdef CSR_HDLTCTL
    cfg.isa += "_shdlt";
#endif
    cfg.priv = "MSU";
    ctx.cpuMemoryViewNew(id, 16, 16);
    ctx.rvNew(id, cfg, id, stderr);
    auto& hart = ctx.harts.at(id);
    hart.addRegion({RegionType::mem, 0x80000000, 0x80000000});
    hart.backdoorWriteCsr(CSR_MENVCFG, MENVCFG_ADUE);
    hart.backdoorWriteCsr(CSR_HENVCFG, HENVCFG_ADUE);
    hart.backdoorWriteCsr(translationCsr, (8ULL << 60) | (root >> 12));
    hart.proc->set_privilege(PRV_S, translationCsr != CSR_SATP);
    hart.setPc(pc);
    return hart;
}

void mapStore(Context& ctx, u64 clean) {
    write64(ctx, root, (0x81004000 >> 2) | PTE_V);
    write64(ctx, 0x81004000, (leaves >> 2) | PTE_V);
    write64(ctx, leaves, (0x81010000 >> 2) | PTE_V | PTE_R | PTE_X | PTE_A | (clean & PTE_U));
    write64(ctx, 0x81010000 + pc, sd);
    write64(ctx, leaf, clean);
}

void commitStore(Hart& hart, u64 target = data) {
    const u64 offset = hart.hartId * 64;
    u64 value = 0x4d43000000000039ULL | (u64(hart.hartId) << 8);
    hart.setRegister(10, page + offset);
    hart.setRegister(6, value);
    hart.memory->storeExecute(0, target + offset, 8, reinterpret_cast<u8*>(&value));
    hart.memory->storeCommit(0);
    hart.commit(pc, sd);
    hart.memory->storeBroadcast(0);
    require(hart.state->pc == pc + 4 && read64(hart.context, target + offset) == value,
            "guest store did not retire at the expected mapping");
}

enum class Order { WinnerFirst, ObserverFirst, RedundantLoserFirst };

void checkCommitOrder(Order order) {
    Context ctx;
    const u64 clean = (data >> 2) | PTE_V | PTE_U | PTE_R | PTE_W | PTE_A;
    const u64 dirty = clean | PTE_D;
    mapStore(ctx, clean);
    auto& observer = addHart(ctx, 0, CSR_HGATP);
    auto& winner = addHart(ctx, 2, CSR_HGATP);
#ifdef CSR_HDLTCTL
    const u64 log0 = 0x82010000, log2 = 0x83010000;
    observer.backdoorWriteCsr(CSR_HDLTCTL, (log0 >> 2) | 1);
    winner.backdoorWriteCsr(CSR_HDLTCTL, (log2 >> 2) | 1);
    winner.mmuStorePhysical(log2, 8, page);
    winner.mmuStore(log2, 8, page, false);
#endif
    ctx.mmuPteCas(2, 1, 1, 100, leaf, 8, clean, dirty, clean, false, true);
    winner.mmuStore(leaf, 8, dirty, false);
    if(order == Order::RedundantLoserFirst) {
#ifdef CSR_HDLTCTL
        observer.mmuStorePhysical(log0, 8, page);
#endif
        ctx.mmuPteCas(0, 1, 1, 101, leaf, 8, clean, dirty, dirty, false, false);
    }
    if(order == Order::WinnerFirst) {
        commitStore(winner);
        commitStore(observer);
    } else {
        commitStore(observer);
        require(read64(ctx, leaf) == clean && ctx.pteCasEvents.size() == 1 &&
                ctx.pteCasEvents.front().hartId == 2,
                "observer published or consumed the pending winner");
        commitStore(winner);
    }
    require(read64(ctx, leaf) == dirty, "winner failed to publish the dirty PTE");
#ifdef CSR_HDLTCTL
    require(winner.state->hdltidx->read() == 1 && observer.state->hdltidx->read() == 0,
            "only the successful CAS may advance INDEX");
#endif
    ctx.checkFinalState();
}

// The backing word stays stale through both mismatches. Preserve the new
// A bit and the changed PPN before the local CAS adds D.
void checkRepeatedMismatch(unsigned translationCsr) {
    Context ctx;
    const u64 initial = (data >> 2) | PTE_V | PTE_R | PTE_W;
    const u64 accessed = initial | PTE_A;
    const u64 remapped = accessed + (1ULL << PTE_PPN_SHIFT);
    mapStore(ctx, initial);
    auto& hart = addHart(ctx, 0, translationCsr);
    ctx.mmuPteCas(0, 0, 1, 100, leaf, 8, initial, accessed | PTE_D, accessed, false, false);
    ctx.mmuPteCas(0, 0, 2, 101, leaf, 8, accessed, accessed | PTE_D, remapped, false, false);
    ctx.mmuPteCas(0, 0, 3, 102, leaf, 8, remapped, remapped | PTE_D, remapped, false, true);
    hart.mmuStore(leaf, 8, remapped | PTE_D, false);
    commitStore(hart, data + 4096);
    require(read64(ctx, leaf) == (remapped | PTE_D), "CAS lost observed PPN or A");
    ctx.checkFinalState();
}

void expectStoreFault(Hart& hart, u64 cause) {
    const u64 before = read64(hart.context, leaf);
    write64(hart.context, data, 0);
    try {
        hart.proc->get_mmu()->store<uint64_t>(page, 1);
    } catch(trap_t& trap) {
        require(trap.cause() == cause && trap.get_tval() == page, "wrong store fault");
        require(read64(hart.context, leaf) == before && read64(hart.context, data) == 0,
                "fault changed PTE or data");
        hart.context.checkFinalState();
        return;
    }
    throw std::runtime_error("expected store fault");
}

void checkPermissionLoss(unsigned translationCsr) {
    Context ctx;
    const bool guestStage = translationCsr == CSR_HGATP;
    const u64 clean = (data >> 2) | PTE_V | PTE_R | PTE_W | PTE_A | (guestStage ? PTE_U : 0);
    mapStore(ctx, clean);
    auto& hart = addHart(ctx, 0, translationCsr);
    ctx.mmuPteCas(0, guestStage, 1, 100, leaf, 8, clean, clean | PTE_D,
                  (clean | PTE_D) & ~PTE_W, false, false);
    expectStoreFault(hart, guestStage ? CAUSE_STORE_GUEST_PAGE_FAULT : CAUSE_STORE_PAGE_FAULT);
}

#ifdef CSR_HDLTCTL
void checkPreCasFault(bool full) {
    Context ctx;
    const u64 log = 0x82010000, index = full ? 512 : 0;
    mapStore(ctx, (data >> 2) | PTE_V | PTE_U | PTE_R | PTE_W | PTE_A);
    auto& hart = addHart(ctx, 0, CSR_HGATP);
    hart.backdoorWriteCsr(CSR_HDLTCTL, (log >> 2) | 1);
    hart.backdoorWriteCsr(CSR_HDLTIDX, index);
    if(!full) hart.mmuStore(log, 8, page, true);
    expectStoreFault(hart, full ? CAUSE_DIRTY_LOG_BUFFER_FAULT : CAUSE_STORE_ACCESS);
    require(hart.state->hdltidx->read() == index, "pre-CAS fault advanced INDEX");
}
#endif

} // namespace

int main() {
    checkCommitOrder(Order::WinnerFirst);
    checkCommitOrder(Order::ObserverFirst);
    checkCommitOrder(Order::RedundantLoserFirst);
    checkRepeatedMismatch(CSR_SATP);
    checkRepeatedMismatch(CSR_VSATP);
    checkPermissionLoss(CSR_SATP);
    checkPermissionLoss(CSR_VSATP);
    checkPermissionLoss(CSR_HGATP);
#ifdef CSR_HDLTCTL
    checkPreCasFault(false);
    checkPreCasFault(true);
#endif

    Context context;
    CpuMemoryView view0(context, context.memory, 1, 1);
    CpuMemoryView view1(context, context.memory, 1, 1);
    view0.bindHartId(0);
    view1.bindHartId(1);
    SpikeIf hart0(&view0, 0, &context.pteCasEvents, &context.pteCasStates);
    SpikeIf hart1(&view1, 1, &context.pteCasEvents, &context.pteCasStates);
    hart0.regions.push_back({RegionType::mem, kPte, 16});
    hart1.regions.push_back({RegionType::mem, kPte, 16});

    u64 observed = 0;
    bool updated = false;
    bool error = false;

    // A local loser consumes no architectural MMU store and receives the
    // complete PTE that defeated its stale expected value.
    context.mmuPteCas(0, 3, 10, 100, kPte, 8,
                      kClean, kDirty, kDirty, false, false);
    hart0.mmuStoreQueue.push(store(kPte, kDirty, false));
    require(hart0.mmio_mmu_pte_update_probe(
                kPte, 8, bytes(kClean), bytes(kDirty),
                reinterpret_cast<u8*>(&observed)),
            "mismatch probe was not handled");
    require(observed == kDirty, "mismatch did not return the full observed PTE");
    require(context.pteCasEvents.empty(), "mismatch event was not consumed");
    require(hart0.mmuStoreQueue.size() == 1,
            "mismatch consumed an architectural store");
    hart0.mmuStoreQueue.pop();

    // A hart that issued no CAS can still observe the terminal PTE from RTL.
    observed = 0;
    require(hart1.mmio_mmu_pte_update_probe(
                kPte, 8, bytes(kClean), bytes(kDirty),
                reinterpret_cast<u8*>(&observed)),
            "observer probe was not handled");
    require(observed == kDirty, "observer did not receive trace-derived PTE state");

    // A software write starts a new PTE epoch and must discard the old
    // trace-derived value.
    view0.storeExecute(0, kPte, 8, bytes(kClean));
    view0.storeCommit(0);
    require(hart0.mmio_store(kPte, 8, bytes(kClean)),
            "software PTE store was not handled");
    view0.storeBroadcast(0);
    require(context.pteCasStates.empty(), "software PTE write did not clear trace state");

    // A winner may be reported before loser mismatches, while Spike serializes
    // the winner first and therefore needs no probe for those losing harts.
    // Keep every terminal in history, but leave only the successful update in
    // the architectural pending queue.  This is the H4 repeated-epoch case.
    const auto historyBeforeRedundantLoser = context.pteCasHistory.size();
    context.mmuPteCas(0, 9, 30, 110, kPte, 8,
                      kClean, kDirty, kClean, false, true);
    context.mmuPteCas(1, 9, 31, 111, kPte, 8,
                      kClean, kDirty, kDirty, false, false);
    require(context.pteCasHistory.size() == historyBeforeRedundantLoser + 2,
            "redundant loser terminal was not retained in history");
    require(context.pteCasEvents.size() == 1,
            "redundant loser remained pending after a known winner");
    observed = 0;
    require(hart1.mmio_mmu_pte_update_probe(
                kPte, 8, bytes(kClean), bytes(kDirty),
                reinterpret_cast<u8*>(&observed)) && observed == kDirty,
            "observer did not use the winner's trace-derived PTE");
    observed = 0;
    require(hart0.mmio_mmu_pte_update_probe(
                kPte, 8, bytes(kClean), bytes(kDirty),
                reinterpret_cast<u8*>(&observed)) &&
            observed == kClean && hart0.pteCasReservationValid,
            "winner was not reserved after an observer ran first");
    hart0.mmuStoreQueue.push(store(kPte, kDirty, false));
    require(hart0.mmio_mmu_compare_exchange(
                kPte, 8, bytes(kClean), bytes(kDirty), &updated, &error) &&
            updated && !error,
            "winner was not consumed after an observer ran first");
    require(context.pteCasEvents.empty() && hart0.mmuStoreQueue.empty(),
            "observer-first winner sequence did not drain");
    view0.storeExecute(0, kPte, 8, bytes(kClean));
    view0.storeCommit(0);
    require(hart0.mmio_store(kPte, 8, bytes(kClean)),
            "repeated-epoch software PTE store was not handled");
    view0.storeBroadcast(0);
    require(context.pteCasStates.empty(),
            "repeated-epoch software PTE store retained trace state");

    // First observe a concurrent A update, then successfully add D.  The
    // second expected value must contain the newly observed A bit.
    const u64 accessed = kClean & ~u64(0x80);
    const u64 initial = accessed & ~u64(0x40);
    context.mmuPteCas(0, 4, 11, 101, kPte, 8,
                      initial, kDirty, accessed, false, false);
    context.mmuPteCas(0, 4, 12, 102, kPte, 8,
                      accessed, kDirty, accessed, false, true);
    observed = 0;
    require(hart0.mmio_mmu_pte_update_probe(
                kPte, 8, bytes(initial), bytes(kDirty),
                reinterpret_cast<u8*>(&observed)),
            "first sequential probe was not handled");
    require(observed == accessed, "new A was not preserved after mismatch");
    observed = 0;
    require(hart0.mmio_mmu_pte_update_probe(
                kPte, 8, bytes(accessed), bytes(kDirty),
                reinterpret_cast<u8*>(&observed)),
            "successful sequential probe was not handled");
    require(observed == accessed && hart0.pteCasReservationValid,
            "successful CAS was not reserved");
    hart0.mmuStoreQueue.push(store(kPte, kDirty, false));
    require(hart0.mmio_mmu_compare_exchange(
                kPte, 8, bytes(accessed), bytes(kDirty), &updated, &error),
            "successful CAS commit was not handled");
    require(updated && !error, "successful CAS returned the wrong terminal state");
    require(context.pteCasEvents.empty() && hart0.mmuStoreQueue.empty() &&
            !hart0.pteCasReservationValid,
            "successful CAS did not drain exactly once");
    expectFailure([&] {
        hart0.mmio_mmu_compare_exchange(
            kPte, 8, bytes(accessed), bytes(kDirty), &updated, &error);
    }, "successful CAS was consumed more than once");
    expectFailure([&] {
        context.mmuPteCas(0, 4, 12, 102, kPte, 8,
                          accessed, kDirty, accessed, false, true);
    }, "consumed PTE CAS identity was accepted again");
    u64 memoryPte = 0;
    context.memory.read(kPte, 8, reinterpret_cast<u8*>(&memoryPte));
    require(memoryPte == kDirty, "successful CAS did not update reference memory");

    // An error reserves and consumes the matching architectural error store.
    // The raw CAS-hit bit is independent of whether the PTE write succeeded.
    context.mmuPteCas(0, 5, 13, 103, kOtherPte, 8,
                      kClean, kDirty, kClean, true, false);
    observed = 0;
    require(hart0.mmio_mmu_pte_update_probe(
                kOtherPte, 8, bytes(kClean), bytes(kDirty),
                reinterpret_cast<u8*>(&observed)),
            "error probe was not handled");
    hart0.mmuStoreQueue.push(store(kOtherPte, kDirty, true));
    updated = true;
    error = false;
    require(hart0.mmio_mmu_compare_exchange(
                kOtherPte, 8, bytes(kClean), bytes(kDirty), &updated, &error),
            "error CAS commit was not handled");
    require(!updated && error, "error CAS returned the wrong terminal state");

    // PMP can reject the implicit PTE write after RTL reports a CAS hit.
    // The failed terminal must retain both raw bits, leave an earlier loser
    // pending, and neither publish a winner nor write reference memory.
    context.mmuPteCas(1, 5, 14, 104, kOtherPte, 8,
                      kClean, kDirty, kDirty, false, false);
    u64 otherBefore = 0;
    context.memory.read(kOtherPte, 8, reinterpret_cast<u8*>(&otherBefore));
    context.mmuPteCas(0, 5, 15, 105, kOtherPte, 8,
                      kClean, kDirty, kClean, true, true);
    require(context.pteCasEvents.size() == 2,
            "failed CAS hit incorrectly removed a pending mismatch");
    require(context.pteCasHistory.back().error &&
            context.pteCasHistory.back().updated,
            "failed CAS hit lost its raw terminal bits");
    require(!memcmp(context.pteCasStates.at(kOtherPte).bytes, bytes(kDirty), 8),
            "failed CAS hit changed trace-derived PTE state");
    observed = 0;
    require(hart1.mmio_mmu_pte_update_probe(
                kOtherPte, 8, bytes(kClean), bytes(kDirty),
                reinterpret_cast<u8*>(&observed)) && observed == kDirty,
            "mismatch was lost after a failed CAS hit");
    observed = 0;
    require(hart0.mmio_mmu_pte_update_probe(
                kOtherPte, 8, bytes(kClean), bytes(kDirty),
                reinterpret_cast<u8*>(&observed)) &&
            observed == kClean && hart0.pteCasReservationValid,
            "failed CAS hit was not reserved for its own hart");
    hart0.mmuStoreQueue.push(store(kOtherPte, kDirty, true));
    updated = false;
    error = false;
    require(hart0.mmio_mmu_compare_exchange(
                kOtherPte, 8, bytes(kClean), bytes(kDirty), &updated, &error) &&
            updated && error,
            "failed CAS hit did not preserve its terminal bits");
    u64 otherAfter = 0;
    context.memory.read(kOtherPte, 8, reinterpret_cast<u8*>(&otherAfter));
    require(otherAfter == otherBefore && context.pteCasEvents.empty() &&
            hart0.mmuStoreQueue.empty() && !hart0.pteCasReservationValid,
            "failed CAS hit changed memory or left pending state");
    const u64 otherDesired = kDirty | u64(0x100);
    context.mmuPteCas(0, 5, 16, 106, kOtherPte, 8,
                      kClean, otherDesired, kClean, true, true);
    require(!memcmp(context.pteCasStates.at(kOtherPte).bytes, bytes(kDirty), 8),
            "failed CAS hit published a different desired PTE");
    observed = 0;
    require(hart0.mmio_mmu_pte_update_probe(
                kOtherPte, 8, bytes(kClean), bytes(otherDesired),
                reinterpret_cast<u8*>(&observed)),
            "second failed CAS hit was not reserved");
    hart0.mmuStoreQueue.push(store(kOtherPte, otherDesired, true));
    require(hart0.mmio_mmu_compare_exchange(
                kOtherPte, 8, bytes(kClean), bytes(otherDesired), &updated, &error) &&
            updated && error,
            "second failed CAS hit was not consumed exactly once");
    context.memory.read(kOtherPte, 8, reinterpret_cast<u8*>(&otherAfter));
    require(otherAfter == otherBefore &&
            !memcmp(context.pteCasStates.at(kOtherPte).bytes, bytes(kDirty), 8),
            "second failed CAS hit changed reference or trace-derived PTE state");
    hart0.checkFinalState();
    hart1.checkFinalState();
    view0.storeExecute(0, kOtherPte, 8, bytes(kClean));
    view0.storeCommit(0);
    require(hart0.mmio_store(kOtherPte, 8, bytes(kClean)),
            "failed-CAS test epoch was not reset by software");
    view0.storeBroadcast(0);
    require(context.pteCasStates.find(kOtherPte) == context.pteCasStates.end(),
            "failed-CAS test retained stale trace-derived state");

    // A local terminal event must match the complete expected and desired
    // values supplied by the page-table walk.
    context.mmuPteCas(0, 7, 20, 105, kPte, 8,
                      kClean, kDirty, kClean, false, true);
    expectFailure([&] {
        u64 value = 0;
        hart0.mmio_mmu_pte_update_probe(
            kPte, 8, bytes(initial), bytes(kDirty),
            reinterpret_cast<u8*>(&value));
    }, "wrong PTE CAS expected value was accepted");
    context.pteCasEvents.clear();
    context.mmuPteCas(0, 7, 21, 106, kPte, 8,
                      kClean, kDirty, kClean, false, true);
    expectFailure([&] {
        u64 value = 0;
        hart0.mmio_mmu_pte_update_probe(
            kPte, 8, bytes(kClean), bytes(accessed),
            reinterpret_cast<u8*>(&value));
    }, "wrong PTE CAS desired value was accepted");
    context.pteCasEvents.clear();

    // A software overwrite is an epoch boundary for pending mismatch-only
    // terminals as well as for the trace-derived PTE value.
    context.mmuPteCas(1, 10, 32, 112, kOtherPte, 8,
                      kClean, kDirty, kDirty, false, false);
    require(context.pteCasEvents.size() == 1,
            "standalone mismatch was not retained for a local probe");
    view0.storeExecute(0, kOtherPte, 8, bytes(kClean));
    view0.storeCommit(0);
    require(hart0.mmio_store(kOtherPte, 8, bytes(kClean)),
            "mismatch epoch-reset store was not handled");
    view0.storeBroadcast(0);
    require(context.pteCasEvents.empty() &&
            context.pteCasStates.find(kOtherPte) == context.pteCasStates.end(),
            "software epoch reset retained an old mismatch");

    // A full logger or logger-store fault can terminate an access before RTL
    // issues a PTE CAS.  The probe must fall through without modifying its
    // output, reserving a CAS, consuming a store, or creating PTE state.
    hart0.invalidatePteCasState(kPte, 16);
    observed = 0xfeedfacecafebeef;
    require(!hart0.mmio_mmu_pte_update_probe(
                kPte, 8, bytes(kClean), bytes(kDirty),
                reinterpret_cast<u8*>(&observed)),
            "pre-CAS fault probe was unexpectedly handled");
    require(observed == 0xfeedfacecafebeef,
            "pre-CAS fault probe modified the observed value");
    require(!hart0.pteCasReservationValid && context.pteCasEvents.empty() &&
            context.pteCasStates.empty() && hart0.mmuStoreQueue.empty(),
            "pre-CAS fault probe changed RVLS state");
    hart0.checkFinalState();

    // A logger-store error is an architectural MMU-store outcome but still
    // has no PTE CAS terminal.  It must be consumed exactly once.
    hart0.mmuStoreQueue.push(store(kPte, kDirty, true));
    require(!hart0.mmio_mmu_store(kPte, 8, bytes(kDirty)),
            "logger-store error was not returned");
    require(hart0.mmuStoreQueue.empty(),
            "logger-store error was not consumed exactly once");
    hart0.checkFinalState();

    // Falling through is not permission to perform an untraced update.  If
    // Spike reaches compare-exchange, the absent reservation remains fatal.
    expectFailure([&] {
        hart0.mmio_mmu_compare_exchange(
            kPte, 8, bytes(kClean), bytes(kDirty), &updated, &error);
    }, "missing PTE CAS terminal was accepted after probe fallthrough");

    context.mmuPteCas(0, 6, 14, 104, kPte, 8,
                      kClean, kDirty, kDirty, false, false);
    expectFailure([&] {
        context.mmuPteCas(0, 6, 14, 104, kPte, 8,
                          kClean, kDirty, kDirty, false, false);
    }, "duplicate PTE CAS identity was accepted");
    expectFailure([&] { context.checkFinalState(); },
                  "residual PTE CAS event passed final drain");
    context.pteCasEvents.clear();

    hart0.mmuStoreQueue.push(store(kPte, kDirty, false));
    expectFailure([&] { hart0.checkFinalState(); },
                  "residual MMU store passed final drain");
    hart0.mmuStoreQueue.pop();

    context.mmuPteCas(0, 8, 22, 107, kPte, 8,
                      kClean, kDirty, kClean, false, true);
    observed = 0;
    require(hart0.mmio_mmu_pte_update_probe(
                kPte, 8, bytes(kClean), bytes(kDirty),
                reinterpret_cast<u8*>(&observed)),
            "reservation drain setup was not handled");
    expectFailure([&] { hart0.checkFinalState(); },
                  "residual PTE CAS reservation passed final drain");
    context.pteCasEvents.clear();
    hart0.pteCasReservationValid = false;
    hart0.checkFinalState();

    std::cout << "RVLS_PTE_CAS_MINIMAL PASS\n";
    return 0;
}
