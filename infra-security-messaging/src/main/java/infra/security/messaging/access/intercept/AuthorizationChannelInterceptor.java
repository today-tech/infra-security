/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.messaging.access.intercept;

import org.jspecify.annotations.Nullable;

import java.util.function.Supplier;

import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.messaging.Message;
import infra.messaging.MessageChannel;
import infra.messaging.support.ChannelInterceptor;
import infra.security.access.AccessDeniedException;
import infra.security.authentication.AuthenticationCredentialsNotFoundException;
import infra.security.authorization.AuthorizationEventPublisher;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.AuthorizationResult;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;

/**
 * Authorizes {@link Message} resources using the provided {@link AuthorizationManager}
 *
 * @author Josh Cummings
 */
public final class AuthorizationChannelInterceptor implements ChannelInterceptor {

  private Supplier<Authentication> authentication = getAuthentication(
          SecurityContextHolder.getContextHolderStrategy());

  private final Logger logger = LoggerFactory.getLogger(this.getClass());

  private final AuthorizationManager<Message<?>> preSendAuthorizationManager;

  private AuthorizationEventPublisher eventPublisher = new NoopAuthorizationEventPublisher();

  /**
   * Creates a new instance
   *
   * @param preSendAuthorizationManager the {@link AuthorizationManager} to use. Cannot
   * be null.
   *
   */
  public AuthorizationChannelInterceptor(AuthorizationManager<Message<?>> preSendAuthorizationManager) {
    Assert.notNull(preSendAuthorizationManager, "preSendAuthorizationManager is required");
    this.preSendAuthorizationManager = preSendAuthorizationManager;
  }

  @Override
  public Message<?> preSend(Message<?> message, MessageChannel channel) {
    this.logger.debug("Authorizing message send");
    AuthorizationResult result = this.preSendAuthorizationManager.authorize(this.authentication, message);
    this.eventPublisher.publishAuthorizationEvent(this.authentication, message, result);
    if (result == null || !result.isGranted()) { // default deny
      this.logger.debug("Failed to authorize message with authorization manager {} and result {}", this.preSendAuthorizationManager, result);
      throw new AccessDeniedException("Access Denied");
    }
    this.logger.debug("Authorized message send");
    return message;
  }

  /**
   * Sets the {@link SecurityContextHolderStrategy} to use. The default action is to use
   * the {@link SecurityContextHolderStrategy} stored in {@link SecurityContextHolder}.
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    this.authentication = getAuthentication(securityContextHolderStrategy);
  }

  /**
   * Use this {@link AuthorizationEventPublisher} to publish the
   * {@link AuthorizationManager} result.
   *
   * @param eventPublisher the publisher for authorization events
   */
  public void setAuthorizationEventPublisher(AuthorizationEventPublisher eventPublisher) {
    Assert.notNull(eventPublisher, "eventPublisher is required");
    this.eventPublisher = eventPublisher;
  }

  private Supplier<Authentication> getAuthentication(SecurityContextHolderStrategy strategy) {
    return () -> {
      Authentication authentication = strategy.getContext().getAuthentication();
      if (authentication == null) {
        throw new AuthenticationCredentialsNotFoundException(
                "An Authentication object was not found in the SecurityContext");
      }
      return authentication;
    };
  }

  private static final class NoopAuthorizationEventPublisher implements AuthorizationEventPublisher {

    @Override
    public <T> void publishAuthorizationEvent(Supplier<Authentication> authentication, T object,
            @Nullable AuthorizationResult result) {

    }

  }

}
