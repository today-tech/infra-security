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

package infra.security.web.access.expression;

import org.jspecify.annotations.Nullable;

import java.util.function.Supplier;

import infra.security.access.expression.SecurityExpressionRoot;
import infra.security.core.Authentication;
import infra.security.web.access.intercept.RequestAuthorizationContext;
import infra.security.web.util.matcher.IpAddressMatcher;
import infra.web.ServerHttpExchange;

/**
 * @author Luke Taylor
 * @author Evgeniy Cheban
 * @author Steve Riesenberg
 */
public class WebSecurityExpressionRoot extends SecurityExpressionRoot<RequestAuthorizationContext> {

  /**
   * Allows direct access to the request object
   */
  public final ServerHttpExchange request;

  /**
   * Creates an instance for the given {@link Supplier} of the {@link Authentication}
   * and {@link ServerHttpExchange}.
   *
   * @param authentication the {@link Supplier} of the {@link Authentication} to use
   * @param context the {@link RequestAuthorizationContext} to use
   */
  public WebSecurityExpressionRoot(Supplier<? extends @Nullable Authentication> authentication, RequestAuthorizationContext context) {
    super(authentication, context);
    this.request = context.getRequest();
  }

  /**
   * Takes a specific IP address or a range using the IP/Netmask (e.g. 192.168.1.0/24 or
   * 202.24.0.0/14).
   *
   * @param ipAddress the address or range of addresses from which the request must
   * come.
   * @return true if the IP address of the current request is in the required range.
   */
  public boolean hasIpAddress(String ipAddress) {
    IpAddressMatcher matcher = new IpAddressMatcher(ipAddress);
    return matcher.matches(this.request);
  }

}
