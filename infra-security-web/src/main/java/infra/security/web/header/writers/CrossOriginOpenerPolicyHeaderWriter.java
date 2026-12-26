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

package infra.security.web.header.writers;

import org.jspecify.annotations.Nullable;

import infra.util.Assert;
import infra.security.web.header.HeaderWriter;
import infra.web.ServerHttpExchange;

/**
 * Inserts the Cross-Origin-Opener-Policy header
 *
 * @author Marcus Da Coregio
 * @see <a href=
 * "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy">
 * Cross-Origin-Opener-Policy</a>
 */
public final class CrossOriginOpenerPolicyHeaderWriter implements HeaderWriter {

  private static final String OPENER_POLICY = "Cross-Origin-Opener-Policy";

  private @Nullable CrossOriginOpenerPolicy policy;

  /**
   * Sets the {@link CrossOriginOpenerPolicy} value to be used in the
   * {@code Cross-Origin-Opener-Policy} header
   *
   * @param openerPolicy the {@link CrossOriginOpenerPolicy} to use
   */
  public void setPolicy(CrossOriginOpenerPolicy openerPolicy) {
    Assert.notNull(openerPolicy, "openerPolicy is required");
    this.policy = openerPolicy;
  }

  @Override
  public void writeHeaders(ServerHttpExchange request) {
    if (this.policy != null && !request.containsResponseHeader(OPENER_POLICY)) {
      request.addHeader(OPENER_POLICY, this.policy.getPolicy());
    }
  }

  public enum CrossOriginOpenerPolicy {

    UNSAFE_NONE("unsafe-none"),

    SAME_ORIGIN_ALLOW_POPUPS("same-origin-allow-popups"),

    SAME_ORIGIN("same-origin");

    private final String policy;

    CrossOriginOpenerPolicy(String policy) {
      this.policy = policy;
    }

    public String getPolicy() {
      return this.policy;
    }

    public static @Nullable CrossOriginOpenerPolicy from(String openerPolicy) {
      for (CrossOriginOpenerPolicy policy : values()) {
        if (policy.getPolicy().equals(openerPolicy)) {
          return policy;
        }
      }
      return null;
    }

  }

}
