use crate::identity::SignerKey;

use crate::{
    ChatError, ConvoMetadata, DebugData, DeliveryInfo, ExternalServices, MessageId, Signer,
    conversation::{
        ConversationIdRef, Convo, ConvoBase, Debuggable, GroupConvo, GroupV1Convo, HasStatus,
        Identified, Typed,
    },
    service_context::ConvoContext,
};

type DelegateGroup = GroupV1Convo;

/// A Conversation between two participants.
#[derive(Debug)]
pub struct DirectV1Convo {
    inner_group: DelegateGroup,
}

impl DirectV1Convo {
    // Constructor must accept multiple SignerKey's
    // While the conversation is limited to 2 participants, each participants may
    // have multiple Installations.
    pub fn new<S: ExternalServices>(
        cx: &mut ConvoContext<'_, S>,
        convo_id: String,
        members: &[SignerKey],
    ) -> Result<Self, ChatError> {
        let mut inner_group = DelegateGroup::new(cx, convo_id)?;
        inner_group.add_signer(cx, members)?;
        Ok(Self { inner_group })
    }

    pub fn load<S: ExternalServices>(
        cx: &mut ConvoContext<'_, S>,
        convo_id: String,
    ) -> Result<Self, ChatError> {
        Ok(Self {
            inner_group: DelegateGroup::load(cx, convo_id)?,
        })
    }
}

impl Identified for DirectV1Convo {
    fn id(&self) -> ConversationIdRef<'_> {
        self.inner_group.id()
    }
}

impl DirectV1Convo {
    pub(crate) const TYPE_NAME: &'static str = "DirectV1";
}

impl Typed for DirectV1Convo {
    fn type_name(&self) -> &'static str {
        Self::TYPE_NAME
    }
}

impl HasStatus for DirectV1Convo {}

impl Debuggable for DirectV1Convo {
    fn debug_data(&self) -> DebugData {
        DebugData::default()
    }
}

impl<S> Convo<S> for DirectV1Convo
where
    S: ExternalServices,
{
    fn send_content(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        content: &[u8],
    ) -> Result<MessageId, ChatError> {
        self.inner_group.send_content(cx, content)
    }

    fn handle_payload(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        payload: &[u8],
        delivery_info: Option<&DeliveryInfo>,
    ) -> Result<crate::ConvoOutcome, ChatError> {
        self.inner_group.handle_payload(cx, payload, delivery_info)
    }

    fn wakeup(&mut self, cx: &mut ConvoContext<'_, S>) -> Result<crate::ConvoOutcome, ChatError> {
        self.inner_group.wakeup(cx)
    }

    fn handle_delivery_report(
        &mut self,
        _cx: &mut ConvoContext<'_, S>,
        _message_id: &str,
        _info: Option<&DeliveryInfo>,
    ) -> Result<(), ChatError> {
        Err(ChatError::UnsupportedFunction(
            self.id().into(),
            "Delivery Report".into(),
        ))
    }
}

impl ConvoBase for DirectV1Convo {
    fn signers(&self) -> Result<Vec<Signer>, ChatError> {
        self.inner_group.signers()
    }

    /// Always empty: a DM's membership is fixed at creation.
    fn pending_signers(&self) -> Result<Vec<Signer>, ChatError> {
        Ok(Vec::new())
    }

    fn can_send(&self) -> bool {
        // A DM is a pairwise GroupV1; defer to the inner group's membership.
        self.inner_group.can_send()
    }

    /// A DM carries no name or description.
    fn metadata(&self) -> Option<ConvoMetadata> {
        None
    }
}
