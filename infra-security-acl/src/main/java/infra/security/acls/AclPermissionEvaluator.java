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

package infra.security.acls;

import org.jspecify.annotations.Nullable;

import java.io.Serializable;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.access.PermissionEvaluator;
import infra.security.acls.domain.DefaultPermissionFactory;
import infra.security.acls.domain.ObjectIdentityRetrievalStrategyImpl;
import infra.security.acls.domain.PermissionFactory;
import infra.security.acls.domain.SidRetrievalStrategyImpl;
import infra.security.acls.model.Acl;
import infra.security.acls.model.AclService;
import infra.security.acls.model.NotFoundException;
import infra.security.acls.model.ObjectIdentity;
import infra.security.acls.model.ObjectIdentityGenerator;
import infra.security.acls.model.ObjectIdentityRetrievalStrategy;
import infra.security.acls.model.Permission;
import infra.security.acls.model.Sid;
import infra.security.acls.model.SidRetrievalStrategy;
import infra.security.core.Authentication;

/**
 * Used by INFRA Security's expression-based access control implementation to evaluate
 * permissions for a particular object using the ACL module. Similar in behaviour to
 * <code> infra.security.acls.AclEntryVoter AclEntryVoter </code>
 *
 * @author Luke Taylor
 */
public class AclPermissionEvaluator implements PermissionEvaluator {

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private final AclService aclService;

  private ObjectIdentityRetrievalStrategy objectIdentityRetrievalStrategy = new ObjectIdentityRetrievalStrategyImpl();

  private ObjectIdentityGenerator objectIdentityGenerator = new ObjectIdentityRetrievalStrategyImpl();

  private SidRetrievalStrategy sidRetrievalStrategy = new SidRetrievalStrategyImpl();

  private PermissionFactory permissionFactory = new DefaultPermissionFactory();

  public AclPermissionEvaluator(AclService aclService) {
    this.aclService = aclService;
  }

  /**
   * Determines whether the user has the given permission(s) on the domain object using
   * the ACL configuration. If the domain object is null, returns false (this can always
   * be overridden using a null check in the expression itself).
   */
  @Override
  public boolean hasPermission(Authentication authentication, @Nullable Object domainObject, Object permission) {
    if (domainObject == null) {
      return false;
    }
    ObjectIdentity objectIdentity = this.objectIdentityRetrievalStrategy.getObjectIdentity(domainObject);
    return checkPermission(authentication, objectIdentity, permission);
  }

  @Override
  public boolean hasPermission(Authentication authentication, Serializable targetId, String targetType,
          Object permission) {
    ObjectIdentity objectIdentity = this.objectIdentityGenerator.createObjectIdentity(targetId, targetType);
    return checkPermission(authentication, objectIdentity, permission);
  }

  private boolean checkPermission(Authentication authentication, ObjectIdentity oid, Object permission) {
    // Obtain the SIDs applicable to the principal
    List<Sid> sids = this.sidRetrievalStrategy.getSids(authentication);
    List<Permission> requiredPermission = resolvePermission(permission);
    if (logger.isDebugEnabled()) {
      this.logger.debug("Checking permission '{}' for object '{}'", permission, oid);
    }
    try {
      // Lookup only ACLs for SIDs we're interested in
      Acl acl = this.aclService.readAclById(oid, sids);
      if (acl.isGranted(requiredPermission, sids, false)) {
        this.logger.debug("Access is granted");
        return true;
      }
      this.logger.debug("Returning false - ACLs returned, but insufficient permissions for this principal");
    }
    catch (NotFoundException nfe) {
      this.logger.debug("Returning false - no ACLs apply for this principal");
    }
    return false;
  }

  List<Permission> resolvePermission(Object permission) {
    if (permission instanceof Integer) {
      return List.of(this.permissionFactory.buildFromMask((Integer) permission));
    }
    if (permission instanceof Permission) {
      return List.of((Permission) permission);
    }
    if (permission instanceof Permission[]) {
      return Arrays.asList((Permission[]) permission);
    }
    if (permission instanceof String permString) {
      Permission p = buildPermission(permString);
      if (p != null) {
        return List.of(p);
      }
    }
    throw new IllegalArgumentException("Unsupported permission: " + permission);
  }

  private Permission buildPermission(String permString) {
    try {
      return this.permissionFactory.buildFromName(permString);
    }
    catch (IllegalArgumentException notfound) {
      return this.permissionFactory.buildFromName(permString.toUpperCase(Locale.ENGLISH));
    }
  }

  public void setObjectIdentityRetrievalStrategy(ObjectIdentityRetrievalStrategy objectIdentityRetrievalStrategy) {
    this.objectIdentityRetrievalStrategy = objectIdentityRetrievalStrategy;
  }

  public void setObjectIdentityGenerator(ObjectIdentityGenerator objectIdentityGenerator) {
    this.objectIdentityGenerator = objectIdentityGenerator;
  }

  public void setSidRetrievalStrategy(SidRetrievalStrategy sidRetrievalStrategy) {
    this.sidRetrievalStrategy = sidRetrievalStrategy;
  }

  public void setPermissionFactory(PermissionFactory permissionFactory) {
    this.permissionFactory = permissionFactory;
  }

}
