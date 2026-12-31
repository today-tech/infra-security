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

package infra.security.web.authentication.session;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

import infra.session.Session;
import infra.web.ServerHttpExchange;

/**
 * Protects against session fixation by invalidating the existing {@link Session}
 * after authentication and obtaining a new one from {@link ServerHttpExchange#getSession()}.
 * The session manager must assign the new session a different ID.
 * <p>
 * By default, the new session inherits the attributes and maximum idle time of
 * the original session. Set {@link #setMigrateSessionAttributes(boolean) migrateSessionAttributes}
 * to {@code false} to copy only attributes whose names start with {@code INFRA_SECURITY_}.
 * <p>
 * If invalidating a session releases resources held by an attribute, override
 * {@link #extractAttributes(Session)} to exclude that attribute from migration.
 *
 * @author Luke Taylor
 */
public class SessionFixationProtectionStrategy extends AbstractSessionFixationProtectionStrategy {

  /**
   * Indicates that the session attributes of an existing session should be migrated to
   * the new session. Defaults to <code>true</code>.
   */
  boolean migrateSessionAttributes = true;

  /**
   * Called to extract the existing attributes from the session, prior to invalidating
   * it. If {@code migrateSessionAttributes} is set to {@code false}, only INFRA Security
   * attributes will be retained. All application attributes will be discarded.
   * <p>
   * You can override this method to control exactly what is transferred to the new
   * session.
   *
   * @param session the session from which the attributes should be extracted
   * @return the map of session attributes which should be transferred to the new
   * session
   */
  protected Map<String, Object> extractAttributes(Session session) {
    return createMigratedAttributeMap(session);
  }

  @Override
  final Session applySessionFixation(ServerHttpExchange request) {
    Session session = request.getSession();
    String originalSessionId = session.getId();
    this.logger.debug("Invalidating session with Id '{}' {} migrating attributes.",
            originalSessionId, this.migrateSessionAttributes ? "and" : "without");
    Map<String, Object> attributesToMigrate = extractAttributes(session);
    Duration maxIdleTime = session.getMaxIdleTime();
    session.invalidate();
    session = request.getSession(); // we now have a new session
    this.logger.debug("Started new session: {}", session.getId());
    transferAttributes(attributesToMigrate, session);
    if (this.migrateSessionAttributes) {
      session.setMaxIdleTime(maxIdleTime);
    }
    return session;
  }

  /**
   * @param attributes the attributes which were extracted from the original session by
   * {@code extractAttributes}
   * @param newSession the newly created session
   */
  void transferAttributes(Map<String, Object> attributes, Session newSession) {
    if (attributes != null) {
      attributes.forEach(newSession::setAttribute);
    }
  }

  private HashMap<String, Object> createMigratedAttributeMap(Session session) {
    HashMap<String, Object> attributesToMigrate = new HashMap<>();
    for (String key : session.getAttributeNames()) {
      if (!this.migrateSessionAttributes && !key.startsWith("INFRA_SECURITY_")) {
        // Only retain INFRA Security attributes
        continue;
      }
      attributesToMigrate.put(key, session.getAttribute(key));
    }
    return attributesToMigrate;
  }

  /**
   * Defines whether attributes should be migrated to a new session or not. Has no
   * effect if you override the {@code extractAttributes} method.
   * <p>
   * Attributes used by INFRA Security (to store cached requests, for example) will
   * still be retained by default, even if you set this value to {@code false}.
   *
   * @param migrateSessionAttributes whether the attributes from the session should be
   * transferred to the new, authenticated session.
   */
  public void setMigrateSessionAttributes(boolean migrateSessionAttributes) {
    this.migrateSessionAttributes = migrateSessionAttributes;
  }

}
