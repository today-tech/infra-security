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

package infra.security.config.annotation.rsocket;

import infra.core.Ordered;

import infra.security.config.Customizer;
import infra.security.rsocket.api.PayloadInterceptor;
import infra.security.rsocket.authentication.AuthenticationPayloadInterceptor;
import infra.security.rsocket.authorization.AuthorizationPayloadInterceptor;

/**
 * The standard order for {@link PayloadInterceptor} to be sorted. The actual values might
 * change, so users should use the {@link #getOrder()} method to calculate the position
 * dynamically rather than copy values.
 *
 * @author Rob Winch
 */
public enum PayloadInterceptorOrder implements Ordered {

  /**
   * Where basic authentication is placed.
   *
   * @see RSocketSecurity#basicAuthentication(Customizer)
   * @deprecated please see {@link PayloadInterceptorOrder#AUTHENTICATION}
   */
  @Deprecated
  BASIC_AUTHENTICATION,
  /**
   * Where JWT based authentication is performed.
   *
   * @see RSocketSecurity#jwt(Customizer)
   * @deprecated please see {@link PayloadInterceptorOrder#AUTHENTICATION}
   */
  @Deprecated
  JWT_AUTHENTICATION,
  /**
   * A generic placeholder for other types of authentication.
   *
   * @see AuthenticationPayloadInterceptor
   */
  AUTHENTICATION,
  /**
   * Where anonymous authentication is placed.
   */
  ANONYMOUS,
  /**
   * Where authorization is placed.
   *
   * @see AuthorizationPayloadInterceptor
   */
  AUTHORIZATION;

  private static final int INTERVAL = 100;

  private int order;

  PayloadInterceptorOrder() {
    this.order = ordinal() * INTERVAL;
  }

  @Override
  public int getOrder() {
    return this.order;
  }

}
