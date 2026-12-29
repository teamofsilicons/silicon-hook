//! Public ingress: route, guard, capture, verify, and record one request.

use url::Url;

use super::{
    ApplicationError, HookApplication, ReceiveOutcome, ReceiveRequestCommand,
    service::{database_time, endpoint_url, map_store_error},
};
use crate::{
    domain::{
        BlockReason, BlockedRequestId, EventId, Hook, SigningSecret,
        request::{CaptureError, CapturedRequest, CapturedRequestParts},
        safety::BlockCheck,
        signature::{HookContext, VerificationOutcome, verify},
    },
    infrastructure::postgres::{
        AcceptEvent, EndpointResolution, EventDelivery, RecordBlockedRequest, StoreError,
    },
};

impl HookApplication {
    /// Receives one provider request on a public endpoint.
    ///
    /// The endpoint is routed first, then the client address is checked
    /// against the hook's block list, then the request is captured exactly.
    /// When the hook requires signatures the request is verified. Then the value
    /// of the sender's `Authorization` header is hidden for good. A verified
    /// request joins the delivery stream and an unverified one is written to
    /// the blocked log and counted against the address.
    ///
    /// A hook that changes between routing and saving is routed and verified
    /// once more, so the sender gets the answer of the hook as it is now.
    ///
    /// # Errors
    ///
    /// Returns not-found for unknown or inactive endpoints, a retired-endpoint
    /// failure for rotated keys, a blocked-address failure, a capture-bound
    /// failure, or a persistence failure.
    pub async fn receive_request(
        &self,
        command: ReceiveRequestCommand,
    ) -> Result<ReceiveOutcome, ApplicationError> {
        if let Some(outcome) = self.receive_once(command.clone()).await? {
            return Ok(outcome);
        }
        self.receive_once(command)
            .await?
            .ok_or(ApplicationError::NotFound)
    }

    /// Returns `None`, with nothing saved, when the hook changed after routing.
    async fn receive_once(
        &self,
        command: ReceiveRequestCommand,
    ) -> Result<Option<ReceiveOutcome>, ApplicationError> {
        let from_trusted_proxy = command.from_trusted_proxy;
        let (hook, now, blocked, public_id, observed) = match self
            .store
            .route_sender(
                &command.silicon_segment,
                &command.endpoint_key,
                (!from_trusted_proxy).then_some(command.remote_ip),
            )
            .await
            .map_err(map_store_error)?
        {
            EndpointResolution::Active {
                hook,
                database_time: at,
                blocked_until,
                public_id,
                observed,
            } => (
                *hook,
                database_time(at)?,
                blocked_until,
                public_id,
                observed,
            ),
            EndpointResolution::Retired => return Err(ApplicationError::EndpointRetired),
            EndpointResolution::AccountDeleted => {
                return Err(ApplicationError::refused(
                    410,
                    "account_deleted",
                    "The Silicon this endpoint belonged to was deleted; it accepts no more requests.",
                ));
            }
            EndpointResolution::Inactive | EndpointResolution::Unknown => {
                return Err(ApplicationError::NotFound);
            }
        };
        if blocked.is_some()
            && let BlockCheck::BlockedUntil(until) = self
                .store
                .check_ip_block(hook.id(), command.remote_ip, now)
                .await
                .map_err(map_store_error)?
        {
            return Err(ApplicationError::IpBlocked { until });
        }

        // `hook.url` in signature expressions is the URL the provider called.
        let hook_url = endpoint_url(
            &self.public_base_url,
            &command.silicon_segment,
            &command.endpoint_key,
        )?;
        let mut request = capture(&self.public_base_url, command, now)?;
        if request
            .content_type()
            .is_some_and(|media_type| media_type == "multipart/form-data")
        {
            // A malformed multipart body is not fatal; expressions that need
            // parts will report the body as unavailable.
            let _parts = request.parse_multipart().await;
        }

        let verified = if hook.signing().is_required() {
            self.verify(&hook, &hook_url, &request)
        } else {
            Ok(())
        };
        // From here on nobody needs the sender's own sign-in any more.
        let request = request.without_authorization();
        match verified {
            Ok(()) => self.accept(hook, request, public_id, observed).await,
            Err(reason) => self
                .block(hook, request, reason, from_trusted_proxy)
                .await
                .map(Some),
        }
    }

    fn verify(
        &self,
        hook: &Hook,
        hook_url: &Url,
        request: &CapturedRequest,
    ) -> Result<(), BlockReason> {
        let secret = hook
            .encrypted_signing_secret()
            .map(|encrypted| self.secret_cipher.decrypt(hook.id(), encrypted))
            .transpose()
            .map_err(|error| BlockReason::material_unavailable(&error.to_string()))?;
        let material = hook
            .signing()
            .config
            .material(secret.as_ref().map(SigningSecret::as_str))
            .map_err(|error| BlockReason::material_unavailable(&error.to_string()))?;
        let hook_id = hook.id().to_string();
        let context = HookContext {
            id: &hook_id,
            url: hook_url.as_str(),
        };
        match verify(&hook.signing().config, request, context, &material) {
            VerificationOutcome::Verified => Ok(()),
            VerificationOutcome::Rejected(reason) => Err(BlockReason::signature(&reason)),
        }
    }

    async fn accept(
        &self,
        hook: Hook,
        request: CapturedRequest,
        public_id: Option<String>,
        observed: bool,
    ) -> Result<Option<ReceiveOutcome>, ApplicationError> {
        // Delivery is queued only while Ting is configured and the hook belongs
        // to a Silicon Accounts Silicon (an IAM-era hook not linked yet has
        // nobody to address).
        let delivery = self.ting.as_ref().map(|_| EventDelivery {
            app_id: self.accounts.app_id().to_owned(),
        });
        match self
            .store
            .accept_event(AcceptEvent {
                public_id,
                observed,
                delivery,
                event_id: EventId::new(),
                hook,
                request,
            })
            .await
        {
            Ok(event) => Ok(Some(ReceiveOutcome::Accepted(event))),
            Err(StoreError::NotFound { entity: "hook" }) => Ok(None),
            Err(error) => Err(map_store_error(error)),
        }
    }

    async fn block(
        &self,
        hook: Hook,
        request: CapturedRequest,
        reason: BlockReason,
        from_trusted_proxy: bool,
    ) -> Result<ReceiveOutcome, ApplicationError> {
        let strike = if from_trusted_proxy {
            None
        } else {
            let strike = self
                .store
                .record_unverified_request(hook.id(), request.remote_ip(), request.received_at())
                .await
                .map_err(map_store_error)?;
            Some(strike)
        };
        tracing::info!(
            hook_id = %hook.id(),
            reason = reason.code(),
            strike = ?strike,
            "unverified webhook request withheld"
        );
        match self
            .store
            .record_blocked_request(RecordBlockedRequest {
                id: BlockedRequestId::new(),
                hook,
                request,
                reason,
            })
            .await
        {
            Ok(blocked) => Ok(ReceiveOutcome::Blocked(blocked)),
            Err(StoreError::NotFound { .. }) => Err(ApplicationError::NotFound),
            Err(error) => Err(map_store_error(error)),
        }
    }
}

fn capture(
    public_base_url: &Url,
    command: ReceiveRequestCommand,
    received_at: time::OffsetDateTime,
) -> Result<CapturedRequest, ApplicationError> {
    let mut url = public_base_url.clone();
    url.set_query(command.query.as_deref());
    url.set_fragment(None);
    url.set_path(&command.path);
    CapturedRequest::new(CapturedRequestParts {
        method: command.method,
        url,
        headers: command.headers,
        body: command.body,
        remote_ip: command.remote_ip,
        received_at,
    })
    .map_err(|error| match error {
        CaptureError::BodyTooLarge
        | CaptureError::HeadersTooLarge
        | CaptureError::TooManyHeaders => ApplicationError::PayloadTooLarge,
        CaptureError::InvalidMethod => ApplicationError::Validation { field: "method" },
    })
}
