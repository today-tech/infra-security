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

package infra.security.authentication;

import infra.util.Assert;

import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationConvention;
import io.micrometer.observation.ObservationRegistry;

/**
 * An {@link AuthenticationManager} that observes the authentication
 *
 * @author Josh Cummings
 */
public final class ObservationAuthenticationManager implements AuthenticationManager {

  private final ObservationRegistry registry;

  private final AuthenticationManager delegate;

  private ObservationConvention<AuthenticationObservationContext> convention = new AuthenticationObservationConvention();

  public ObservationAuthenticationManager(ObservationRegistry registry, AuthenticationManager delegate) {
    Assert.notNull(registry, "observationRegistry is required");
    Assert.notNull(delegate, "authenticationManager is required");
    this.registry = registry;
    this.delegate = delegate;
  }

  @Override
  @SuppressWarnings("NullAway") // Dataflow analysis limitation
  public Authentication authenticate(Authentication authentication) throws AuthenticationException {
    AuthenticationObservationContext context = new AuthenticationObservationContext();
    context.setAuthenticationRequest(authentication);
    context.setAuthenticationManagerClass(this.delegate.getClass());
    return Observation.createNotStarted(this.convention, () -> context, this.registry).observe(() -> {
      Authentication result = this.delegate.authenticate(authentication);
      context.setAuthenticationResult(result);
      return result;
    });
  }

  /**
   * Use the provided convention for reporting observation data
   *
   * @param convention The provided convention
   *
   */
  public void setObservationConvention(ObservationConvention<AuthenticationObservationContext> convention) {
    Assert.notNull(convention, "The observation convention is required");
    this.convention = convention;
  }

}
