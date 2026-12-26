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

package infra.security.messaging.util.matcher;

import org.jspecify.annotations.Nullable;

import infra.messaging.Message;
import infra.messaging.MessageHeaders;
import infra.messaging.simp.SimpMessageHeaderAccessor;
import infra.messaging.simp.SimpMessageType;
import infra.util.Assert;
import infra.util.ObjectUtils;

/**
 * A {@link MessageMatcher} that matches if the provided {@link Message} has a type that
 * is the same as the {@link SimpMessageType} that was specified in the constructor.
 *
 * @author Rob Winch
 *
 */
public class SimpMessageTypeMatcher implements MessageMatcher<Object> {

  private final SimpMessageType typeToMatch;

  /**
   * Creates a new instance
   *
   * @param typeToMatch the {@link SimpMessageType} that will result in a match. Cannot
   * be null.
   */
  public SimpMessageTypeMatcher(SimpMessageType typeToMatch) {
    Assert.notNull(typeToMatch, "typeToMatch is required");
    this.typeToMatch = typeToMatch;
  }

  @Override
  public boolean matches(Message<?> message) {
    MessageHeaders headers = message.getHeaders();
    SimpMessageType messageType = SimpMessageHeaderAccessor.getMessageType(headers);
    return this.typeToMatch == messageType;
  }

  @Override
  public boolean equals(@Nullable Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof SimpMessageTypeMatcher otherMatcher)) {
      return false;
    }
    return ObjectUtils.nullSafeEquals(this.typeToMatch, otherMatcher.typeToMatch);
  }

  @Override
  public int hashCode() {
    // Using nullSafeHashCode for proper array hashCode handling
    return ObjectUtils.nullSafeHashCode(this.typeToMatch);
  }

  @Override
  public String toString() {
    return "SimpMessageTypeMatcher [typeToMatch=" + this.typeToMatch + "]";
  }

}
