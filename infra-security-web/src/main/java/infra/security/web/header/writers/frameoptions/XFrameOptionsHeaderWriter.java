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

package infra.security.web.header.writers.frameoptions;

import org.jspecify.annotations.Nullable;

import infra.util.Assert;
import infra.security.web.header.HeaderWriter;
import infra.web.ServerHttpExchange;

/**
 * {@code HeaderWriter} implementation for the X-Frame-Options headers. When using the
 * ALLOW-FROM directive the actual value is determined by a {@code AllowFromStrategy}.
 *
 * @author Marten Deinum
 * @author Rob Winch
 * @author Ankur Pathak
 */
public final class XFrameOptionsHeaderWriter implements HeaderWriter {

  public static final String XFRAME_OPTIONS_HEADER = "X-Frame-Options";

  private final @Nullable AllowFromStrategy allowFromStrategy;

  private final XFrameOptionsMode frameOptionsMode;

  /**
   * Creates an instance with {@link XFrameOptionsMode#DENY}
   */
  public XFrameOptionsHeaderWriter() {
    this(XFrameOptionsMode.DENY);
  }

  /**
   * Creates a new instance
   *
   * @param frameOptionsMode the {@link XFrameOptionsMode} to use. If using
   * {@link XFrameOptionsMode#ALLOW_FROM}, use Content-Security-Policy with the <a href=
   * "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors">frame-ancestors</a>
   * directive instead.
   */
  public XFrameOptionsHeaderWriter(XFrameOptionsMode frameOptionsMode) {
    Assert.notNull(frameOptionsMode, "frameOptionsMode is required");
    Assert.isTrue(!XFrameOptionsMode.ALLOW_FROM.equals(frameOptionsMode),
            "ALLOW_FROM requires an AllowFromStrategy. Please use "
                    + "FrameOptionsHeaderWriter(AllowFromStrategy allowFromStrategy) instead");
    this.frameOptionsMode = frameOptionsMode;
    this.allowFromStrategy = null;
  }

  /**
   * Creates a new instance with {@link XFrameOptionsMode#ALLOW_FROM}.
   *
   * @param allowFromStrategy the strategy for determining what the value for ALLOW_FROM
   * is.
   * @see AllowFromStrategy
   * @deprecated ALLOW-FROM is an obsolete directive that no longer works in modern
   * browsers. Instead use Content-Security-Policy with the <a href=
   * "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors">frame-ancestors</a>
   * directive.
   */
  @Deprecated
  public XFrameOptionsHeaderWriter(AllowFromStrategy allowFromStrategy) {
    Assert.notNull(allowFromStrategy, "allowFromStrategy is required");
    this.frameOptionsMode = XFrameOptionsMode.ALLOW_FROM;
    this.allowFromStrategy = allowFromStrategy;
  }

  /**
   * Writes the X-Frame-Options header value, overwritting any previous value.
   *
   * @param request the request
   */
  @Override
  public void writeHeaders(ServerHttpExchange request) {
    if (XFrameOptionsMode.ALLOW_FROM.equals(this.frameOptionsMode)) {
      Assert.notNull(this.allowFromStrategy,
              "AllowFromStrategy cannot be null when frameOptionsMode is ALLOW_FROM");
      String allowFromValue = this.allowFromStrategy.getAllowFromValue(request);
      if (XFrameOptionsMode.DENY.getMode().equals(allowFromValue)) {
        if (!request.containsResponseHeader(XFRAME_OPTIONS_HEADER)) {
          request.setHeader(XFRAME_OPTIONS_HEADER, XFrameOptionsMode.DENY.getMode());
        }
      }
      else if (allowFromValue != null) {
        if (!request.containsResponseHeader(XFRAME_OPTIONS_HEADER)) {
          request.setHeader(XFRAME_OPTIONS_HEADER, XFrameOptionsMode.ALLOW_FROM.getMode() + " " + allowFromValue);
        }
      }
    }
    else {
      request.setHeader(XFRAME_OPTIONS_HEADER, this.frameOptionsMode.getMode());
    }
  }

  /**
   * The possible values for the X-Frame-Options header.
   *
   * @author Rob Winch
   */
  public enum XFrameOptionsMode {

    DENY("DENY"),

    SAMEORIGIN("SAMEORIGIN"),

    /**
     * @deprecated ALLOW-FROM is an obsolete directive that no longer works in modern
     * browsers. Instead use Content-Security-Policy with the <a href=
     * "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors">frame-ancestors</a>
     * directive.
     */
    @Deprecated
    ALLOW_FROM("ALLOW-FROM");

    private final String mode;

    XFrameOptionsMode(String mode) {
      this.mode = mode;
    }

    /**
     * Gets the mode for the X-Frame-Options header value. For example, DENY,
     * SAMEORIGIN, ALLOW-FROM. Cannot be null.
     *
     * @return the mode for the X-Frame-Options header value.
     */
    private String getMode() {
      return this.mode;
    }

  }

}
