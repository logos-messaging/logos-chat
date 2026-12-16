/// A direct convo type which is based on GroupV3.
use crate::identity::SignerKey;

use crate::{
    ChatError, ConvoMetadata, DebugData, DeliveryInfo, ExternalServices, MessageId, Signer,
    conversation::{
        ConversationIdRef, Convo, ConvoBase, ConvoStatus, Debuggable, GroupV3Convo, HasStatus,
        Identified, Typed,
    },
    service_context::{ConvoContext, ServiceContext, TxContext},
};

type DelegateGroup = GroupV3Convo;

/// A Conversation between two participants.
#[derive(Debug)]
pub struct DirectV2Convo {
    inner_group: DelegateGroup,
}

impl DirectV2Convo {
    /// Create a new DM
    pub fn create<S: ExternalServices>(
        cx: &mut ConvoContext<'_, S>,
        signers: &[SignerKey],
    ) -> Result<Self, ChatError> {
        let inner_group = DelegateGroup::new(cx, "DM", "", signers)?;
        Ok(Self { inner_group })
    }

    /// Rebuilds the DM from its scope. See [`GroupV3Convo::load`].
    pub fn load<S: ExternalServices>(cx: &mut TxContext<'_, S>) -> Result<Self, ChatError> {
        Ok(Self {
            inner_group: DelegateGroup::load(cx)?,
        })
    }

    /// See [`GroupV3Convo::init`].
    pub(crate) fn init<S: ExternalServices>(
        &self,
        cx: &mut ServiceContext<S>,
    ) -> Result<(), ChatError> {
        self.inner_group.init(cx)
    }
}

impl Identified for DirectV2Convo {
    fn id(&self) -> ConversationIdRef<'_> {
        self.inner_group.id()
    }
}

impl DirectV2Convo {
    pub(crate) const TYPE_NAME: &'static str = "DirectV2";
}

impl Typed for DirectV2Convo {
    fn type_name(&self) -> &'static str {
        Self::TYPE_NAME
    }
}

impl HasStatus for DirectV2Convo {
    fn status(&self) -> ConvoStatus {
        self.inner_group.status()
    }
}

impl Debuggable for DirectV2Convo {
    fn debug_data(&self) -> DebugData {
        self.inner_group.debug_data()
    }
}

impl<S> Convo<S> for DirectV2Convo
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
        message_id: &str,
        info: &DeliveryInfo,
    ) -> Result<(), ChatError> {
        Convo::<S>::handle_delivery_report(&mut self.inner_group, message_id, info)
    }
}

impl ConvoBase for DirectV2Convo {
    fn signers(&self) -> Result<Vec<Signer>, ChatError> {
        self.inner_group.signers()
    }

    /// Always empty: a DM's membership is fixed at creation.
    fn pending_signers(&self) -> Result<Vec<Signer>, ChatError> {
        self.inner_group.signers()
    }

    fn can_send(&self) -> bool {
        self.inner_group.can_send()
    }

    fn metadata(&self) -> Option<ConvoMetadata> {
        None
    }
}
