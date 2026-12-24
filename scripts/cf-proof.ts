// Install only in the trusted T3 server's workflows directory. Uses T3 Labs globals.
export default T3.workflow(
  "cf-proof",
  {
    version: 1,
    payload: Schema.Struct({
      threadId: Schema.String, generation: Schema.String, receipt: Schema.String,
      status: Schema.Literals(["CAUGHT", "MISSED"]),
    }),
    asks: { proofMiss: "First Proof missed a break" },
  },
  Effect.fn(function* ({ threadId, generation, receipt, status }) {
    const missed = status === "MISSED";
    const checkpoint = generation.slice(0, 12);
    yield* T3.subject({ threadId });
    yield* T3.tags(["code-factory", status.toLowerCase()]);
    yield* T3.title(`First Proof · ${missed ? "Test missed the break" : "Test caught the break"} · ${checkpoint}`);
    let review = "No question";
    if (missed) {
      const answer = yield* T3.ask("review", {
        kind: "proofMiss",
        title: `The test still passed after a deliberate break at ${checkpoint}. Open the linked thread to check the latest proof. How should this result be recorded?`,
        choices: ["Reviewed", "Follow up separately"],
        data: { generation, receipt },
      });
      review = Option.isNone(answer) ? "Unanswered" : answer.value.choice;
    }
    return { status, generation, receipt, review, releaseApproval: false };
  }),
);
