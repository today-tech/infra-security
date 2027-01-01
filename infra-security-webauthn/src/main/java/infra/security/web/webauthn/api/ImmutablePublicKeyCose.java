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

package infra.security.web.webauthn.api;

import org.jspecify.annotations.Nullable;
import infra.util.Assert;

import java.util.Arrays;
import java.util.Base64;

/**
 * An immutable {@link PublicKeyCose}
 *
 * @author Rob Winch
 */
public class ImmutablePublicKeyCose implements PublicKeyCose {

  private final byte[] bytes;

  /**
   * Creates a new instance.
   *
   * @param bytes the raw bytes of the public key.
   */
  public ImmutablePublicKeyCose(byte @Nullable [] bytes) {
    Assert.notNull(bytes, "bytes is required");
    this.bytes = Arrays.copyOf(bytes, bytes.length);
  }

  @Override
  public byte[] getBytes() {
    return Arrays.copyOf(this.bytes, this.bytes.length);
  }

  /**
   * Creates a new instance form a Base64 URL encoded String
   *
   * @param base64EncodedString the base64EncodedString encoded String
   * @return the public key decoded from the Base64 representation
   */
  public static ImmutablePublicKeyCose fromBase64(String base64EncodedString) {
    byte[] decode = Base64.getUrlDecoder().decode(base64EncodedString);
    return new ImmutablePublicKeyCose(decode);
  }

}
