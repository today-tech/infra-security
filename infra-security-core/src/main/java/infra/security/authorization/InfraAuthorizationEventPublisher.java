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

package infra.security.authorization;

import org.jspecify.annotations.Nullable;

import java.util.function.Predicate;
import java.util.function.Supplier;

import infra.context.ApplicationEventPublisher;
import infra.util.Assert;
import infra.security.authorization.event.AuthorizationDeniedEvent;
import infra.security.authorization.event.AuthorizationGrantedEvent;
import infra.security.core.Authentication;

/**
 * An implementation of {@link AuthorizationEventPublisher} that uses Infra event
 * publishing support.
 * <p>
 * Because {@link AuthorizationGrantedEvent}s typically require additional business logic
 * to decide whether to publish, this implementation only publishes
 * {@link AuthorizationDeniedEvent}s.
 *
 * @author Parikshit Dutta
 * @author Josh Cummings
 */
public final class InfraAuthorizationEventPublisher implements AuthorizationEventPublisher {

  private final ApplicationEventPublisher eventPublisher;

  private Predicate<AuthorizationResult> shouldPublishResult = (result) -> !result.isGranted();

  /**
   * Construct this publisher using Infra {@link ApplicationEventPublisher}
   */
  public InfraAuthorizationEventPublisher(ApplicationEventPublisher eventPublisher) {
    Assert.notNull(eventPublisher, "eventPublisher is required");
    this.eventPublisher = eventPublisher;
  }

  /**
   * {@inheritDoc}
   */
  @Override
  public <T> void publishAuthorizationEvent(Supplier<Authentication> authentication, T object, @Nullable AuthorizationResult result) {
    if (result == null) {
      return;
    }
    if (!this.shouldPublishResult.test(result)) {
      return;
    }
    AuthorizationDeniedEvent<T> failure = new AuthorizationDeniedEvent<>(authentication, object, result);
    this.eventPublisher.publishEvent(failure);
  }

  /**
   * Use this predicate to test whether to publish an event.
   *
   * <p>
   * Since you cannot publish a {@code null} event, checking for null is already
   * performed before this test is run
   *
   * @param shouldPublishResult the test to perform on non-{@code null} events
   */
  public void setShouldPublishResult(Predicate<AuthorizationResult> shouldPublishResult) {
    Assert.notNull(shouldPublishResult, "shouldPublishResult is required");
    this.shouldPublishResult = shouldPublishResult;
  }

}
